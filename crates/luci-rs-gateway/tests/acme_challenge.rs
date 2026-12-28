//! The answer to a certificate authority (HTTP-01). In place of uhttpd this
//! server is the one that has to give it, or no certificate is renewed.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use luci_rs_broker::protocol::{BrokerRequest, BrokerResponse};
use luci_rs_gateway::broker_client::{BoxFuture, BrokerClient, BrokerClientError};
use luci_rs_gateway::config::GatewayConfig;
use luci_rs_gateway::routes::{build_plain_http_router, build_router, AppState};
use serde_json::json;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const TOKEN: &str = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr_oA";

/// Has the answer to one token.
#[derive(Debug, Clone, Default)]
struct Challenges(Arc<Mutex<Vec<String>>>);

impl BrokerClient for Challenges {
    fn send<'a>(
        &'a self,
        req: BrokerRequest,
    ) -> BoxFuture<'a, Result<BrokerResponse, BrokerClientError>> {
        Box::pin(async move {
            let BrokerRequest::AcmeChallenge { token } = req else {
                panic!("{req:?}");
            };
            self.0.lock().unwrap().push(token.clone());
            Ok(if token == TOKEN {
                BrokerResponse::ok(json!({ "answer": format!("{TOKEN}.thumb") }))
            } else {
                BrokerResponse::err(404, "no such challenge")
            })
        })
    }
}

async fn get(app: &Router, host: &str, path: &str) -> (StatusCode, String, String) {
    let request = Request::builder().uri(path).header(header::HOST, host);
    let answer = app.clone().oneshot(request.body(Body::empty()).unwrap());
    let answer = answer.await.unwrap();
    let status = answer.status();
    let to = answer.headers().get(header::LOCATION);
    let to = to.map_or("", |v| v.to_str().unwrap()).to_owned();
    let body = answer.into_body().collect().await.unwrap().to_bytes();
    (status, to, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn the_challenge_is_answered_and_everything_else_goes_to_https() {
    let config = GatewayConfig {
        allowed_hosts: vec!["router.lan".into()],
        ..GatewayConfig::default()
    };
    let broker = Challenges::default();
    let state = Arc::new(AppState::new(config, broker.clone(), None));
    let port_80 = build_plain_http_router(Arc::clone(&state), 443);
    let whole = build_router(state);
    let path = format!("/.well-known/acme-challenge/{TOKEN}");

    // The authority uses the name in the certificate, whatever the operator
    // has allowed for the interface.
    let (status, _, body) = get(&port_80, "router.example.org", &path).await;
    assert_eq!((status, body), (StatusCode::OK, format!("{TOKEN}.thumb")));
    let (status, _, body) = get(&whole, "router.lan", &path).await;
    assert_eq!((status, body), (StatusCode::OK, format!("{TOKEN}.thumb")));
    for app in [&port_80, &whole] {
        let (status, ..) = get(app, "router.lan", "/.well-known/acme-challenge/other").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    // The broker is not even asked for something that is no token.
    let asked = broker.0.lock().unwrap().len();
    for odd in ["..%2f..%2fetc%2fshadow", "a.b", "%00", &"a".repeat(129)] {
        let (status, ..) = get(
            &port_80,
            "router.lan",
            &format!("/.well-known/acme-challenge/{odd}"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{odd}");
    }
    assert_eq!(broker.0.lock().unwrap().len(), asked);

    let (status, to, _) = get(&port_80, "router.lan", "/admin?x=1").await;
    assert_eq!(status, StatusCode::PERMANENT_REDIRECT);
    assert_eq!(to, "https://router.lan/admin?x=1");
    let (status, ..) = get(&port_80, "evil.example", "/").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
