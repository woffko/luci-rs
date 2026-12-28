//! Authenticated WebSocket reverse proxy (`/ws/app/{app_id}`) for `luci-app-ttyd`.
//! The WebSockets of plugins share the address: see [`crate::plugin_ws`].
//!
//! Verifies `HttpOnly` session cookie, mandatory `Origin` header (anti-CSWSH),
//! and broker ACL authorization (`BrokerRequest::AuthorizeWs`) BEFORE switching protocols.
//! The upstream is on this device: the proxy speaks plain `ws://`.

use crate::broker_client::BrokerClient;
use crate::plugin_ws;
use crate::routes::{peer_ip_from_ext, AppState};
use crate::security::{
    extract_session_cookie, is_valid_app_id, validate_same_origin, RequestScheme,
};
use crate::slots::SlotLimits;
use axum::extract::ws::{close_code, CloseFrame, Message as AxumMsg, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::{header, Extensions, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::{SinkExt, StreamExt};
use luci_rs_broker::protocol::BrokerRequest;
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message as TungMsg;
use tokio_tungstenite::WebSocketStream;
use tracing::warn;

const MAX_WS_FRAME_BYTES: usize = 1024 * 1024; // 1 MiB
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Time a browser has to take the end of a session and to answer it.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);
/// Sessions at the same time. An upgraded connection has left the connection
/// limits of its listener. Only somebody who may use the terminal gets here,
/// so a network has no share of its own.
pub(crate) const WS_SESSIONS: SlotLimits = SlotLimits {
    total: 8,
    per_net: 8,
    per_addr: 4,
};

/// The addresses behind a `ws://` URL on this device, or `None` for any other
/// URL. The broker accepts the same set as a new value of `ttyd_upstream`, but
/// an older configuration may hold something else.
///
/// `localhost` is not looked up: the gateway's jail has no hosts file, so a
/// name server would decide where the keystrokes go.
pub fn loopback_ws_addrs(url: &str) -> Option<Vec<SocketAddr>> {
    let uri: Uri = url.parse().ok()?;
    let authority = uri.authority()?;
    if uri.scheme_str() != Some("ws") || authority.as_str().contains('@') {
        return None;
    }
    let port = match authority.port_u16() {
        Some(0) => return None,
        Some(port) => port,
        None if authority.as_str() == authority.host() => 80,
        // There is something behind the colon, or nothing, but no port.
        None => return None,
    };
    let host = authority.host().trim_matches(['[', ']']);
    let ips: Vec<IpAddr> = if host.eq_ignore_ascii_case("localhost") {
        vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()]
    } else {
        vec![host.parse().ok().filter(IpAddr::is_loopback)?]
    };
    let addrs = ips.into_iter().map(|ip| SocketAddr::new(ip, port));
    Some(addrs.collect())
}

pub async fn ws_app_handler<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(app_id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    ext: Extensions,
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

    let plugin_socket = state
        .plugins
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&app_id)
        .and_then(|m| m.kind.ws_socket().map(str::to_owned));
    if let Some(socket) = plugin_socket {
        let client = peer_ip_from_ext(&ext);
        return plugin_ws::open(state, app_id, &socket, cookie, client, ws).await;
    }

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

    let Some(upstream_addrs) = loopback_ws_addrs(&upstream_url) else {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"ok": false, "error":
                "ttyd_upstream must be a ws:// URL on 127.0.0.1, [::1] or localhost"})),
        )
            .into_response();
    };
    let Some(slot) = state.ws_slots.try_acquire(peer_ip_from_ext(&ext)) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "5")],
            Json(json!({"ok": false, "error": "too many open terminal sessions"})),
        )
            .into_response();
    };

    let requested_tty = headers
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|p| p.split(',').any(|s| s.trim() == "tty"));

    // Before the protocol is switched: the page of ttyd would try again at once
    // and without end if the connection opened and then broke.
    let upstream = match connect_upstream(&upstream_url, &upstream_addrs, requested_tty).await {
        Ok(upstream) => upstream,
        Err(err) => {
            warn!(app = %app_id, "no connection to ttyd: {err}");
            return (
                StatusCode::BAD_GATEWAY,
                Json(json!({"ok": false, "error": "ttyd is not running"})),
            )
                .into_response();
        }
    };
    // The size of a message is checked when it is complete, that of a frame
    // when its header arrives.
    let ws = ws
        .max_message_size(MAX_WS_FRAME_BYTES)
        .max_frame_size(MAX_WS_FRAME_BYTES)
        // Else the answers to a flood of pings pile up without end.
        .max_write_buffer_size(2 * MAX_WS_FRAME_BYTES);
    let ws_configured = if requested_tty {
        ws.protocols(["tty"])
    } else {
        ws
    };

    let state_for_ws = Arc::clone(&state);
    ws_configured.on_upgrade(move |client_socket| async move {
        // Held until the session has ended. If the upgrade fails, this
        // closure is dropped, and the place with it.
        let _slot = slot;
        proxy_bidirectional(client_socket, upstream, state_for_ws, cookie).await;
    })
}

async fn connect_upstream(
    url: &str,
    addrs: &[SocketAddr],
    tty: bool,
) -> Result<WebSocketStream<TcpStream>, String> {
    let mut req = url
        .into_client_request()
        .map_err(|e| format!("invalid upstream ws url: {e}"))?;
    if tty {
        req.headers_mut()
            .insert("Sec-WebSocket-Protocol", HeaderValue::from_static("tty"));
    }

    let limits = WebSocketConfig::default()
        .max_message_size(Some(MAX_WS_FRAME_BYTES))
        .max_frame_size(Some(MAX_WS_FRAME_BYTES));
    let (upstream, _resp) = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, async {
        let tcp = TcpStream::connect(addrs).await?;
        tokio_tungstenite::client_async_with_config(req, tcp, Some(limits)).await
    })
    .await
    .map_err(|_| "upstream WebSocket connect timed out".to_owned())?
    .map_err(|e| format!("upstream connect failed: {e}"))?;
    Ok(upstream)
}

async fn proxy_bidirectional<B: BrokerClient>(
    client_ws: WebSocket,
    upstream_ws: WebSocketStream<TcpStream>,
    state: Arc<AppState<B>>,
    cookie: String,
) {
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
                // The page of ttyd starts a new shell by itself, unless the
                // code says that the old one has ended as it should.
                TungMsg::Close(close) => {
                    return close.map(|c| close_frame(c.code.into(), c.reason.as_str()));
                }
                TungMsg::Frame(_) => continue,
            };
            if client_tx.send(mapped).await.is_err() {
                break;
            }
        }
        None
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
                return close_frame(close_code::NORMAL, "idle for too long");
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
                return close_frame(close_code::POLICY, "session ended");
            }
        }
    };

    let close = tokio::select! {
        () = c_to_u => None,
        close = u_to_c => close,
        close = session_watchdog => Some(close),
    };
    // ttyd learns of the end now, not when the browser has answered.
    drop((up_tx, up_rx));
    let farewell = async {
        if let Some(close) = close {
            let _ = client_tx.send(AxumMsg::Close(Some(close))).await;
        }
        // Also the answer to a browser that has closed. One that still sends
        // is heard until it has answered: closing the connection before would
        // reset it, and the last output would be lost.
        if client_tx.close().await.is_ok() {
            while let Some(Ok(_)) = client_rx.next().await {}
        }
    };
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, farewell).await;
}

fn close_frame(code: u16, reason: &str) -> CloseFrame {
    CloseFrame {
        code,
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_urls_on_this_device() {
        let v4 = |port: u16| SocketAddr::from(([127, 0, 0, 1], port));
        let v6 = |port: u16| SocketAddr::from((Ipv6Addr::LOCALHOST, port));
        for (url, want) in [
            (crate::config::DEFAULT_TTYD_UPSTREAM, vec![v4(7681)]),
            ("ws://[::1]:7681/ws", vec![v6(7681)]),
            ("ws://LocalHost:7681/ws", vec![v4(7681), v6(7681)]),
            ("ws://127.0.0.1/ws", vec![v4(80)]),
            ("ws://127.0.0.1", vec![v4(80)]),
        ] {
            assert_eq!(loopback_ws_addrs(url), Some(want), "{url}");
        }
        for url in [
            "",
            "127.0.0.1:7681",
            "http://127.0.0.1:7681/ws",
            "wss://127.0.0.1:7681/ws",
            "ws://192.0.2.44:7681/ws",
            "ws://[2001:db8::1]:7681/ws",
            "ws://[::ffff:192.0.2.1]:7681/ws",
            "ws://0.0.0.0:7681/ws",
            "ws://example.com/ws",
            "ws://localhost.example.com:7681/ws",
            "ws://127.0.0.1@192.0.2.44/ws",
            "ws://192.0.2.44@127.0.0.1/ws",
            "ws://127.0.0.1:99999/ws",
            "ws://127.0.0.1:0/ws",
            "ws://127.0.0.1:/ws",
        ] {
            assert_eq!(loopback_ws_addrs(url), None, "{url}");
        }
    }
}
