//! Authenticated WebSocket reverse proxy (`/ws/app/{app_id}`) for `luci-app-ttyd`
//! and future WebSocket-enabled LuCI apps.
//!
//! Verifies `HttpOnly` session cookie, mandatory `Origin` header (anti-CSWSH),
//! and broker ACL authorization (`BrokerRequest::AuthorizeWs`) BEFORE switching protocols.

use crate::broker_client::BrokerClient;
use crate::routes::AppState;
use crate::security::{
    extract_session_cookie, is_valid_app_id, validate_same_origin, RequestScheme,
};
use axum::extract::ws::{Message as AxumMsg, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::{SinkExt, StreamExt};
use luci_rs_broker::protocol::BrokerRequest;
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as TungMsg;
use tracing::warn;

const MAX_WS_FRAME_BYTES: usize = 1024 * 1024; // 1 MiB
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

pub async fn ws_app_handler<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(app_id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    ws: WebSocketUpgrade,
) -> Response {
    if !is_valid_app_id(&app_id) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": "invalid app_id"})),
        )
            .into_response();
    }

    // Mandatory Origin verification prevents Cross-Site WebSocket Hijacking (CSWSH).
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, true) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"ok": false, "error": "cross-origin WebSocket rejected"})),
        )
            .into_response();
    }

    let Some(cookie) = extract_session_cookie(&headers) else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"ok": false, "error": "authentication required"})),
        )
            .into_response();
    };

    let auth = match state
        .broker
        .send(BrokerRequest::AuthorizeWs {
            cookie: cookie.clone(),
            app_id: app_id.clone(),
        })
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"ok": false, "error": e.to_string()})),
            )
                .into_response();
        }
    };
    if !auth.ok {
        let code = StatusCode::from_u16(auth.status).unwrap_or(StatusCode::FORBIDDEN);
        return (code, Json(auth)).into_response();
    }

    let upstream_url = match app_id.as_str() {
        "luci-app-ttyd" => state.config.ttyd_upstream.clone(),
        _ => {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"ok": false, "error": "no upstream configured for app"})),
            )
                .into_response();
        }
    };

    let requested_tty = headers
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|p| p.split(',').any(|s| s.trim() == "tty"));

    let negotiated_subproto = requested_tty.then(|| "tty".to_owned());
    let ws_configured = if requested_tty {
        ws.protocols(["tty"]).max_message_size(MAX_WS_FRAME_BYTES)
    } else {
        ws.max_message_size(MAX_WS_FRAME_BYTES)
    };

    let state_for_ws = Arc::clone(&state);
    ws_configured.on_upgrade(move |client_socket| async move {
        if let Err(err) = proxy_bidirectional(
            client_socket,
            &upstream_url,
            negotiated_subproto,
            state_for_ws,
            cookie,
        )
        .await
        {
            warn!(app = %app_id, error = %err, "WebSocket proxy session ended");
        }
    })
}

async fn proxy_bidirectional<B: BrokerClient>(
    client_ws: WebSocket,
    upstream_url: &str,
    subprotocol: Option<String>,
    state: Arc<AppState<B>>,
    cookie: String,
) -> Result<(), String> {
    let mut req = upstream_url
        .into_client_request()
        .map_err(|e| format!("invalid upstream ws url: {e}"))?;
    if let Some(proto) = subprotocol {
        if let Ok(val) = proto.parse() {
            req.headers_mut().insert("Sec-WebSocket-Protocol", val);
        }
    }

    let (upstream_ws, _resp) = tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        tokio_tungstenite::connect_async(req),
    )
    .await
    .map_err(|_| "upstream WebSocket connect timed out".to_owned())?
    .map_err(|e| format!("upstream connect failed: {e}"))?;

    let (mut client_tx, mut client_rx) = client_ws.split();
    let (mut up_tx, mut up_rx) = upstream_ws.split();
    let last_activity = Arc::new(Mutex::new(Instant::now()));

    let act_c = Arc::clone(&last_activity);
    let c_to_u = async {
        while let Some(Ok(msg)) = client_rx.next().await {
            // Only payload is activity: ttyd and browsers exchange pings all
            // the time, which would keep an unused terminal open for ever.
            if matches!(msg, AxumMsg::Text(_) | AxumMsg::Binary(_)) {
                *act_c.lock().await = Instant::now();
            }
            let mapped = match msg {
                AxumMsg::Text(t) => TungMsg::Text(t.to_string().into()),
                AxumMsg::Binary(b) => TungMsg::Binary(b),
                AxumMsg::Ping(p) => TungMsg::Ping(p),
                AxumMsg::Pong(p) => TungMsg::Pong(p),
                AxumMsg::Close(_) => {
                    let _ = up_tx.send(TungMsg::Close(None)).await;
                    break;
                }
            };
            if up_tx.send(mapped).await.is_err() {
                break;
            }
        }
    };

    let act_u = Arc::clone(&last_activity);
    let u_to_c = async {
        while let Some(Ok(msg)) = up_rx.next().await {
            if matches!(msg, TungMsg::Text(_) | TungMsg::Binary(_)) {
                *act_u.lock().await = Instant::now();
            }
            let mapped = match msg {
                TungMsg::Text(t) => AxumMsg::Text(t.to_string().into()),
                TungMsg::Binary(b) => AxumMsg::Binary(b),
                TungMsg::Ping(p) => AxumMsg::Ping(p),
                TungMsg::Pong(p) => AxumMsg::Pong(p),
                TungMsg::Close(_) => {
                    let _ = client_tx.send(AxumMsg::Close(None)).await;
                    break;
                }
                TungMsg::Frame(_) => continue,
            };
            if client_tx.send(mapped).await.is_err() {
                break;
            }
        }
        let _ = client_tx.flush().await;
    };

    // Periodically verify the broker session is still alive and enforce idle timeout.
    let act_w = Arc::clone(&last_activity);
    let session_watchdog = async {
        let mut tick = tokio::time::interval(
            state
                .config
                .ws_session_check_interval
                .max(Duration::from_millis(10)),
        );
        tick.tick().await;
        loop {
            tick.tick().await;
            if act_w.lock().await.elapsed() >= state.config.ws_idle_timeout {
                break;
            }
            let alive = state
                .broker
                .send(BrokerRequest::SessionInfo {
                    cookie: cookie.clone(),
                    touch: false,
                })
                .await
                .is_ok_and(|r| r.ok);
            if !alive {
                break;
            }
        }
    };

    tokio::select! {
        _ = c_to_u => {},
        _ = u_to_c => {},
        _ = session_watchdog => {},
    }
    Ok(())
}
