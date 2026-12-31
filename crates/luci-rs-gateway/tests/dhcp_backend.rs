//! `GET /api/dhcp-backend`: what the page gets of the broker's answer.
#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt;
use luci_rs_broker::protocol::{BrokerRequest, BrokerResponse};
use luci_rs_gateway::broker_client::{BoxFuture, BrokerClient, BrokerClientError};
use luci_rs_gateway::config::GatewayConfig;
use luci_rs_gateway::routes::{build_router, AppState};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const GOOD: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const OLD: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

/// Answers the one question for the cookie [`GOOD`], or is not there.
#[derive(Debug, Clone, Default)]
struct Broker {
    backend: Option<Value>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl BrokerClient for Broker {
    fn send<'a>(
        &'a self,
        req: BrokerRequest,
    ) -> BoxFuture<'a, Result<BrokerResponse, BrokerClientError>> {
        Box::pin(async move {
            let BrokerRequest::GetDhcpBackend { cookie } = req else {
                return Ok(BrokerResponse::err(400, "another question"));
            };
            let good = cookie == GOOD;
            self.asked.lock().unwrap().push(cookie);
            let backend = self.backend.clone().ok_or(BrokerClientError::Timeout)?;
            Ok(if good {
                BrokerResponse::ok(backend)
            } else {
                BrokerResponse::err(401, "session expired or invalid")
            })
        })
    }
}

async fn ask(broker: &Broker, method: &str, cookie: Option<&str>) -> (StatusCode, String, Value) {
    let config = GatewayConfig {
        www_root: "/nonexistent/www".into(),
        menu_dir: "/nonexistent/menu.d".into(),
        acl_dir: "/nonexistent/acl.d".into(),
        lmo_dir: "/nonexistent/i18n".into(),
        plugins_dir: "/nonexistent/apps".into(),
        allowed_hosts: vec!["router.lan".into()],
        ..Default::default()
    };
    let app = build_router(Arc::new(AppState::new(config, broker.clone(), None)));
    let mut req = Request::builder()
        .method(method)
        .uri("/api/dhcp-backend")
        .header(header::HOST, "router.lan");
    if let Some(cookie) = cookie {
        req = req.header(header::COOKIE, format!("luci_rs_sid={cookie}"));
    }
    let resp = app.oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
    let status = resp.status();
    let kept = resp.headers().get(header::CACHE_CONTROL);
    let kept = kept.map_or("", |v| v.to_str().unwrap()).to_owned();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&body).unwrap_or_default();
    (status, kept, body)
}

#[tokio::test]
async fn the_page_gets_the_backend_and_nothing_is_kept() {
    let backend = json!({
        "v4": { "kea": "active", "taken": ["lan"] },
        "v6": { "kea": "off" },
        "served": { "lan": { "v4": false, "v6": true } },
        "dnsmasq_ipv6": false,
        "odhcpd": true,
    });
    let broker = Broker {
        backend: Some(backend.clone()),
        ..Broker::default()
    };
    let (status, kept, body) = ask(&broker, "GET", Some(GOOD)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(kept, "no-store");
    assert_eq!(body, json!({ "ok": true, "backend": backend }));
    assert_eq!(*broker.asked.lock().unwrap(), [GOOD]);
    // It only reads.
    let (status, _, _) = ask(&broker, "POST", Some(GOOD)).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn an_error_tells_nothing_of_the_backend() {
    let broker = Broker {
        backend: Some(json!({ "v4": { "kea": "active" } })),
        ..Broker::default()
    };
    // Without a cookie the broker is not even asked.
    let (status, kept, body) = ask(&broker, "GET", None).await;
    assert_eq!((status, &*kept), (StatusCode::UNAUTHORIZED, "no-store"));
    assert_eq!(body["backend"], Value::Null);
    assert!(broker.asked.lock().unwrap().is_empty());

    let (status, kept, body) = ask(&broker, "GET", Some(OLD)).await;
    assert_eq!((status, &*kept), (StatusCode::UNAUTHORIZED, "no-store"));
    assert_eq!(body["ok"], json!(false));
    assert_eq!(body["backend"], Value::Null);

    let (status, kept, body) = ask(&Broker::default(), "GET", Some(GOOD)).await;
    assert_eq!((status, &*kept), (StatusCode::BAD_GATEWAY, "no-store"));
    assert_eq!(body["ok"], json!(false));
}
