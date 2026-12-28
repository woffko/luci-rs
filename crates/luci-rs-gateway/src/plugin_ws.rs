//! WebSocket sessions of plugins (`/ws/app/<plugin id>`).
//!
//! Every binary message is one frame, a tag and its payload, and goes to the
//! daemon of the plugin over its Unix socket with the length in front. The
//! gateway does not know what a session is about. It only sees to it that
//! - the first frame of the browser opens a session. That needs a ticket of
//!   the broker, which the daemon checks;
//! - no other control message gets through but the one that ends the session,
//!   above all not the notices that only the broker may send;
//! - the connection ends with the web session, and typing keeps that alive
//!   while the output of a program does not.

use crate::broker_client::BrokerClient;
use crate::routes::{api_error, broker_json_response, AppState};
use axum::body::Bytes;
use axum::extract::ws::{close_code, CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use bytes::{Buf, BytesMut};
use futures_util::{poll, SinkExt, StreamExt};
use luci_rs_broker::protocol::BrokerRequest;
use serde_json::{Map, Value};
use std::net::IpAddr;
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Notify;
use tokio::time::{sleep, sleep_until, timeout, Instant, MissedTickBehavior};
use tracing::warn;

/// A tag and 64 KiB of payload.
pub const MAX_FRAME_BYTES: usize = 64 * 1024 + 1;
/// Longer messages are read to their end, so that the browser gets to know the
/// reason; beyond this the connection just ends.
const MAX_READ_BYTES: usize = 1024 * 1024;
/// Input that waits for the daemon before the browser is no longer read.
const MAX_WAITING_BYTES: usize = 1024 * 1024;

const TAG_DATA: u8 = 0x00;
const TAG_RESIZE: u8 = 0x01;
const TAG_FLOW_CONTROL: u8 = 0x02;
const TAG_STATUS: u8 = 0x03;
const TAG_CONTROL: u8 = 0x04;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Time the browser has for the frame that opens the session.
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
/// Typing tells the broker at most this often that somebody is there.
const TOUCH_INTERVAL: Duration = Duration::from_secs(30);
/// Time the daemon has to end a session itself after `kill_session`.
const KILL_TIMEOUT: Duration = Duration::from_secs(5);
/// Time a browser has to take the reason why it is over. One that reads nothing
/// does not get to know it.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
/// Time to answer one that is leaving or has shown no sign of life.
const LEAVE_TIMEOUT: Duration = Duration::from_secs(1);
/// Room for what the daemon sends, so that small frames do not need a read each.
const READ_BYTES: usize = 16 * 1024;

/// Connects a browser with the daemon of a plugin. The caller has checked the
/// origin. Everything that can fail does so before the protocol is switched.
pub(crate) async fn open<B: BrokerClient>(
    state: Arc<AppState<B>>,
    plugin_id: String,
    socket: &str,
    cookie: String,
    client: IpAddr,
    ws: WebSocketUpgrade,
) -> Response {
    match state.broker.send(session_info(&cookie, false)).await {
        Ok(info) if info.ok => {}
        Ok(info) => return broker_json_response(info),
        Err(e) => return api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
    let Some(slot) = state.ws_slots.try_acquire(client) else {
        let mut resp = api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many open terminal sessions",
        );
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
        return resp;
    };
    let connected = async {
        let path =
            luci_rs_plugin_sdk::resolve_socket_path(&state.config.plugin_socket_root, socket)
                .map_err(|e| e.to_string())?;
        timeout(CONNECT_TIMEOUT, UnixStream::connect(path))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())
    };
    let plugin = match connected.await {
        Ok(stream) => stream,
        Err(e) => {
            warn!(plugin = %plugin_id, "no connection to the plugin: {e}");
            return api_error(StatusCode::BAD_GATEWAY, "the plugin is not running");
        }
    };
    ws.max_message_size(MAX_READ_BYTES)
        .max_frame_size(MAX_READ_BYTES)
        // Else the answers to a flood of pings pile up without end.
        .max_write_buffer_size(MAX_READ_BYTES)
        .on_upgrade(move |browser| async move {
            // Held until the session has ended.
            let _slot = slot;
            let end = bridge(browser, plugin, &state, &cookie).await;
            if end.code == close_code::POLICY || end.code == close_code::ERROR {
                warn!(plugin = %plugin_id, "plugin session closed: {}", end.reason);
            }
        })
}

fn session_info(cookie: &str, touch: bool) -> BrokerRequest {
    BrokerRequest::SessionInfo {
        cookie: cookie.to_owned(),
        touch,
    }
}

/// How a session ended, for the browser and the log.
#[derive(Debug, Clone, Copy)]
struct End {
    code: u16,
    reason: &'static str,
}

const fn end(code: u16, reason: &'static str) -> End {
    End { code, reason }
}

const SESSION_ENDED: End = end(close_code::POLICY, "session ended");
/// The browser has left; nobody is there to be told.
const LEFT: End = end(close_code::ABNORMAL, "");

async fn bridge<B: BrokerClient>(
    browser: WebSocket,
    plugin: UnixStream,
    state: &AppState<B>,
    cookie: &str,
) -> End {
    let (mut to_browser, mut from_browser) = browser.split();
    let (mut from_plugin, mut to_plugin) = plugin.into_split();
    let ping_interval = state.config.ws_ping_interval.max(Duration::from_millis(10));
    let (typed, taking) = (Notify::new(), Notify::new());
    let alive = |touch| async move {
        let answer = state.broker.send(session_info(cookie, touch)).await;
        answer.is_ok_and(|info| info.ok)
    };

    // The browser is read while the daemon takes nothing: else nobody would
    // notice that it has left or wants the session ended.
    let up = async {
        let started = Instant::now();
        let (mut open, mut killed) = (false, None);
        let (mut heard, mut taken_at) = (started, started);
        // The daemon still takes frames. After that its last words are still
        // on their way to the browser, so this is not the end yet.
        let mut taken = true;
        let mut waiting = BytesMut::new();
        loop {
            let full = waiting.len() >= MAX_WAITING_BYTES;
            let (deadline, late) = match killed {
                _ if !open => {
                    let late = end(close_code::POLICY, "no session was opened in time");
                    (started + OPEN_TIMEOUT, late)
                }
                Some(at) => {
                    let limit = KILL_TIMEOUT.min(ping_interval);
                    (at + limit, end(close_code::NORMAL, ""))
                }
                None if full => {
                    let late = end(close_code::ERROR, "the plugin takes no input");
                    (taken_at + 3 * ping_interval, late)
                }
                None => (heard + 3 * ping_interval, LEFT),
            };
            let next = tokio::select! {
                next = from_browser.next(), if !full => next,
                sent = to_plugin.write(&waiting), if !waiting.is_empty() => {
                    match sent {
                        Ok(n) if n > 0 => {
                            waiting.advance(n);
                            taken_at = Instant::now();
                        }
                        _ => {
                            waiting.clear();
                            taken = false;
                        }
                    }
                    continue;
                }
                // It takes output: its answers to the pings are behind that.
                () = taking.notified() => {
                    heard = Instant::now();
                    continue;
                }
                () = sleep_until(deadline) => return late,
            };
            heard = Instant::now();
            let frame = match next {
                Some(Ok(Message::Binary(frame))) => frame,
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
                Some(Ok(Message::Text(_))) => {
                    return end(close_code::UNSUPPORTED, "binary messages only")
                }
                Some(Ok(Message::Close(_)) | Err(_)) | None => return LEFT,
            };
            let frame = match check_browser_frame(frame, open) {
                Ok(frame) => frame,
                Err(reason) => return end(close_code::POLICY, reason),
            };
            if !open {
                // The web session may have ended since the upgrade.
                if !alive(true).await {
                    return SESSION_ENDED;
                }
                open = true;
            } else if frame[0] == TAG_DATA {
                typed.notify_one();
            } else if frame[0] == TAG_CONTROL {
                killed.get_or_insert(heard);
            }
            if taken {
                waiting.extend_from_slice(&(frame.len() as u32).to_be_bytes());
                waiting.extend_from_slice(&frame);
                // Counts from the moment that it is full.
                taken_at = heard;
            }
        }
    };

    let down = async {
        let mut ping = tokio::time::interval(ping_interval);
        ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
        ping.tick().await;
        let mut read = BytesMut::new();
        loop {
            if read.capacity() - read.len() < READ_BYTES / 4 {
                read.reserve(READ_BYTES);
            }
            let message = match take_plugin_frame(&mut read) {
                Err(reason) => return end(close_code::ERROR, reason),
                Ok(Some(frame)) if matches!(frame[0], TAG_DATA | TAG_STATUS | TAG_CONTROL) => {
                    Message::Binary(frame)
                }
                Ok(Some(_)) => continue,
                Ok(None) => tokio::select! {
                    // Keeps what it has read when the other one is first.
                    n = from_plugin.read_buf(&mut read) => match n {
                        Ok(n) if n > 0 => continue,
                        _ if read.is_empty() => return end(close_code::NORMAL, ""),
                        _ => return end(close_code::ERROR, "the plugin sent half a frame"),
                    },
                    _ = ping.tick() => Message::Ping(Bytes::new()),
                },
            };
            let mut send = pin!(to_browser.send(message));
            let sent = match poll!(send.as_mut()) {
                Poll::Ready(sent) => sent,
                // A browser that takes nothing for so long is as good as gone.
                Poll::Pending => match timeout(3 * ping_interval, send).await {
                    Ok(sent) => {
                        taking.notify_one();
                        sent
                    }
                    Err(_) => return LEFT,
                },
            };
            if sent.is_err() {
                return LEFT;
            }
        }
    };

    let watch = async {
        let pause = state.config.ws_session_check_interval;
        loop {
            sleep(pause.max(Duration::from_millis(10))).await;
            if !alive(false).await {
                return SESSION_ENDED;
            }
        }
    };

    let keep_alive = async {
        loop {
            typed.notified().await;
            if !alive(true).await {
                return SESSION_ENDED;
            }
            sleep(TOUCH_INTERVAL).await;
        }
    };

    let end = tokio::select! {
        end = up => end,
        end = down => end,
        end = watch => end,
        end = keep_alive => end,
    };
    drop((from_plugin, to_plugin));
    let farewell = async {
        if end.code == LEFT.code {
            // Sends the answer to a browser that has closed properly.
            let _ = to_browser.close().await;
            return;
        }
        let close = Message::Close(Some(CloseFrame {
            code: end.code,
            reason: end.reason.into(),
        }));
        if to_browser.send(close).await.is_ok() {
            // Closing a connection that still brings something resets it, and
            // what is on its way to the browser is lost. So the browser is
            // heard, no longer listened to, until it has answered.
            while let Some(Ok(_)) = from_browser.next().await {}
        }
    };
    // The end of a long output takes its time on a slow line.
    let patience = match end.code {
        close_code::ABNORMAL => LEAVE_TIMEOUT,
        close_code::NORMAL => CLOSE_TIMEOUT.max(3 * ping_interval),
        _ => CLOSE_TIMEOUT,
    };
    let _ = timeout(patience, farewell).await;
    end
}

/// Takes the next frame out of what the daemon has sent, if it is complete.
fn take_plugin_frame(read: &mut BytesMut) -> Result<Option<Bytes>, &'static str> {
    let Some(length) = read.first_chunk::<4>() else {
        return Ok(None);
    };
    let length = u32::from_be_bytes(*length) as usize;
    if length == 0 || length > MAX_FRAME_BYTES {
        return Err("the plugin sent a malformed frame");
    }
    if read.len() < 4 + length {
        read.reserve(4 + length - read.len());
        return Ok(None);
    }
    read.advance(4);
    Ok(Some(read.split_to(length).freeze()))
}

/// Lets through what a browser may send to a plugin. A control message is
/// written anew, so that the daemon cannot read another one out of the same
/// bytes, for instance out of a key that is there twice.
fn check_browser_frame(frame: Bytes, open: bool) -> Result<Bytes, &'static str> {
    if frame.len() > MAX_FRAME_BYTES {
        return Err("message too long");
    }
    match frame.first() {
        Some(&(TAG_DATA | TAG_RESIZE | TAG_FLOW_CONTROL)) if open => Ok(frame),
        Some(&(TAG_DATA | TAG_RESIZE | TAG_FLOW_CONTROL)) => Err("the session is not open"),
        Some(&TAG_CONTROL) => {
            let message: Map<String, Value> =
                serde_json::from_slice(&frame[1..]).map_err(|_| "malformed control message")?;
            let wanted = if open { "kill_session" } else { "open_session" };
            if message.get("op").and_then(Value::as_str) != Some(wanted) {
                return Err("control message not allowed");
            }
            let mut out = vec![TAG_CONTROL];
            serde_json::to_writer(&mut out, &message).map_err(|_| "malformed control message")?;
            if out.len() > MAX_FRAME_BYTES {
                return Err("control message too long");
            }
            Ok(out.into())
        }
        _ => Err("unknown message"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(frame: &[u8], open: bool) -> Result<Vec<u8>, &'static str> {
        check_browser_frame(Bytes::copy_from_slice(frame), open).map(|f| f.to_vec())
    }

    #[test]
    fn a_browser_opens_one_session_and_may_end_it() {
        let open = b"\x04{\"op\":\"open_session\",\"ticket\":\"a.b\",\"cols\":80}";
        let kill = b"\x04{\"op\":\"kill_session\"}";
        let sent = check(open, false).unwrap();
        assert_eq!(sent[0], TAG_CONTROL);
        assert_eq!(
            serde_json::from_slice::<Value>(&sent[1..]).unwrap(),
            serde_json::json!({"op": "open_session", "ticket": "a.b", "cols": 80})
        );
        assert_eq!(check(kill, true).unwrap(), kill);
        // Not twice, and nothing before it.
        for (frame, opened) in [
            (open.as_slice(), true),
            (kill, false),
            (b"\x00ls\n", false),
            (b"\x01{}", false),
            (b"\x02\x01", false),
        ] {
            assert!(check(frame, opened).is_err(), "{frame:?}");
        }
        for frame in [b"\x00ls\n".as_slice(), b"\x00", b"\x01{}", b"\x02\x01"] {
            assert_eq!(check(frame, true).unwrap(), frame);
        }
    }

    #[test]
    fn nothing_else_gets_through() {
        for frame in [
            b"".as_slice(),
            b"\x03{\"event\":\"ready\"}",
            b"\x05",
            b"\xff",
            b"\x04",
            b"\x04[]",
            b"\x04{\"op\":\"kill_session\"} x",
            b"\x04{\"op\":\"revoke_session\",\"signed_revoke\":\"a.b\"}",
            b"\x04{\"op\":\"session_opened\"}",
            b"\x04{\"op\":\"KILL_SESSION\"}",
            b"\x04{\"op\":[\"kill_session\"]}",
            b"\x04{\"Op\":\"kill_session\"}",
            // The last one counts here, and only that one is passed on.
            b"\x04{\"op\":\"kill_session\",\"op\":\"revoke_session\"}",
        ] {
            assert!(check(frame, true).is_err(), "{frame:?}");
            assert!(check(frame, false).is_err(), "{frame:?}");
        }
        let twice = b"\x04{\"op\":\"revoke_session\",\"\\u006fp\":\"kill_session\"}";
        assert_eq!(
            check(twice, true).unwrap(),
            b"\x04{\"op\":\"kill_session\"}"
        );
    }
}
