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
use crate::budget::json_cost;
use crate::routes::{api_error, broker_json_response, AppState};
use axum::body::Bytes;
use axum::extract::ws::{close_code, CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use bytes::{Buf, BytesMut};
use futures_util::{poll, SinkExt, StreamExt};
use luci_rs_broker::protocol::BrokerRequest;
use luci_rs_plugin_sdk::resolve_socket_path;
use serde_json::{Map, Value};
use std::future::Future;
use std::net::IpAddr;
use std::path::Path;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Notify;
use tokio::time::{sleep, sleep_until, timeout, timeout_at, Instant, MissedTickBehavior};
use tracing::warn;

/// A tag and 64 KiB of payload.
pub const MAX_FRAME_BYTES: usize = 64 * 1024 + 1;
/// Longer messages are read to their end, so that the browser gets to know the
/// reason; beyond this the connection just ends.
const MAX_READ_BYTES: usize = 1024 * 1024;
/// The frame that opens a session. The largest ticket, for 16 profiles with long
/// names, takes 2.5 KiB of it; the rest is for fields of the plugin.
const MAX_OPEN_BYTES: usize = 8 * 1024;
/// The frame that ends a session.
const MAX_KILL_BYTES: usize = 256;
/// Memory for a parsed control message ([`json_cost`]): [`MAX_OPEN_BYTES`] of
/// text with a few dozen fields, not thousands of tiny elements.
const MAX_CONTROL_COST: usize = 64 * 1024;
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
/// Time the daemon has to take the last input of a browser that has left.
const LAST_INPUT_TIMEOUT: Duration = Duration::from_secs(2);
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
    // Before anything is taken: whoever has no right to any session of the
    // plugin must not use up places, nor connections of the daemon.
    let question = BrokerRequest::AuthorizePluginWs {
        cookie: cookie.clone(),
        plugin_id: plugin_id.clone(),
    };
    match state.broker.send(question).await {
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
    let plugin = match connect(&state.config.plugin_socket_root, socket).await {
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

/// Connects to a socket that a manifest names. The error is for the log only:
/// it may hold a path.
pub(crate) async fn connect(root: &Path, socket: &str) -> Result<UnixStream, String> {
    let (root, socket) = (root.to_owned(), socket.to_owned());
    let resolved = tokio::task::spawn_blocking(move || resolve_socket_path(&root, &socket));
    let path = resolved
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    timeout(CONNECT_TIMEOUT, UnixStream::connect(path))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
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
    let typed = Notify::new();
    let outflow = Outflow::default();
    let alive = |touch| async move {
        let answer = state.broker.send(session_info(cookie, touch)).await;
        answer.is_ok_and(|info| info.ok)
    };

    let mut waiting = BytesMut::new();
    // The browser is read while the daemon takes nothing: else nobody would
    // notice that it has left or wants the session ended.
    let up = async {
        let started = Instant::now();
        let (mut open, mut killed) = (false, None);
        let (mut heard, mut taken_at, mut held_up) = (started, started, started);
        // The daemon still takes frames. After that its last words are still
        // on their way to the browser, so this is not the end yet.
        let mut taken = true;
        loop {
            let full = waiting.len() >= MAX_WAITING_BYTES;
            let (deadline, late) = match killed {
                _ if !open => {
                    let late = end(close_code::POLICY, "no session was opened in time");
                    (started + OPEN_TIMEOUT, late)
                }
                Some(at) => {
                    // The time in which a slow browser holds up the last
                    // output of the daemon does not count, within limits.
                    let limit = held_up.max(at) + KILL_TIMEOUT.min(ping_interval);
                    let limit = limit.min(at + 3 * ping_interval);
                    (limit, end(close_code::NORMAL, ""))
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
                () = outflow.moved.notified() => {
                    heard = Instant::now();
                    held_up = heard;
                    continue;
                }
                () = sleep_until(deadline) => {
                    if outflow.waits.load(Ordering::Relaxed)
                        && killed.is_some_and(|at| at.elapsed() < 3 * ping_interval)
                    {
                        held_up = Instant::now();
                        continue;
                    }
                    return late;
                }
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
                if killed.is_some() {
                    // Clicked twice. The daemon has been told.
                    continue;
                }
                killed = Some(heard);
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
        // A browser that takes nothing for so long is as good as gone.
        let limit = 3 * ping_interval;
        let mut read = BytesMut::new();
        loop {
            let message = match take_plugin_frame(&mut read) {
                Err(reason) => return end(close_code::ERROR, reason),
                Ok(Some(frame)) if matches!(frame[0], TAG_DATA | TAG_STATUS | TAG_CONTROL) => {
                    Message::Binary(frame)
                }
                Ok(Some(_)) => continue,
                Ok(None) => {
                    // What came together goes on together.
                    if !outflow.run(to_browser.flush(), limit).await {
                        return LEFT;
                    }
                    if read.capacity() - read.len() < READ_BYTES / 4 {
                        read.reserve(READ_BYTES);
                    }
                    tokio::select! {
                        // Keeps what it has read when the other one is first.
                        n = from_plugin.read_buf(&mut read) => match n {
                            Ok(n) if n > 0 => continue,
                            _ if read.is_empty() => return end(close_code::NORMAL, ""),
                            _ => return end(close_code::ERROR, "the plugin sent half a frame"),
                        },
                        _ = ping.tick() => Message::Ping(Bytes::new()),
                    }
                }
            };
            if !outflow.run(to_browser.feed(message), limit).await {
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
    let last_input = async move {
        // What the browser has sent before it left is still for the daemon,
        // which must not be held up by its own output meanwhile.
        if end.code == LEFT.code && !waiting.is_empty() {
            let mut nowhere = tokio::io::sink();
            let deliver = async {
                tokio::select! {
                    _ = to_plugin.write_all(&waiting) => {}
                    _ = tokio::io::copy(&mut from_plugin, &mut nowhere) => {}
                }
            };
            let _ = timeout(LAST_INPUT_TIMEOUT, deliver).await;
        }
        // The daemon learns of the end now, not when the browser has answered.
        drop((from_plugin, to_plugin));
    };
    let farewell = async {
        if end.code == LEFT.code {
            // Sends the answer to a browser that has closed properly.
            let _ = timeout(LEAVE_TIMEOUT, to_browser.close()).await;
            return;
        }
        // The end of a long output takes its time on a slow line.
        let limit = match end.code {
            close_code::NORMAL => CLOSE_TIMEOUT.max(3 * ping_interval),
            _ => CLOSE_TIMEOUT,
        };
        let started = Instant::now();
        let close = Message::Close(Some(CloseFrame {
            code: end.code,
            reason: end.reason.into(),
        }));
        if outflow.run(to_browser.send(close), limit).await {
            // Closing a connection that still brings something resets it, and
            // what is on its way to the browser is lost. So the browser is
            // heard, no longer listened to, until it has answered. For one
            // that has always kept up, nothing much is on its way.
            let limit = if outflow.slow.load(Ordering::Relaxed) {
                limit
            } else {
                CLOSE_TIMEOUT
            };
            let answer = async { while let Some(Ok(_)) = from_browser.next().await {} };
            let _ = timeout_at(started + limit, answer).await;
        }
    };
    tokio::join!(last_input, farewell);
    end
}

/// The way to the browser, and what the other direction has to know of it.
#[derive(Default)]
struct Outflow {
    /// The browser has to take something before the next step.
    waits: AtomicBool,
    /// It has done so.
    moved: Notify,
    /// It has had to be waited for at some time, so a lot of output may still
    /// be on its way when the last of it is written.
    slow: AtomicBool,
}

impl Outflow {
    /// False if the browser has gone or has taken nothing for `limit`.
    async fn run<F>(&self, step: F, limit: Duration) -> bool
    where
        F: Future<Output = Result<(), axum::Error>>,
    {
        let mut step = pin!(step);
        if let Poll::Ready(done) = poll!(step.as_mut()) {
            return done.is_ok();
        }
        self.slow.store(true, Ordering::Relaxed);
        self.waits.store(true, Ordering::Relaxed);
        let done = timeout(limit, step).await;
        self.waits.store(false, Ordering::Relaxed);
        self.moved.notify_one();
        matches!(done, Ok(Ok(())))
    }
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
            let (wanted, limit) = if open {
                ("kill_session", MAX_KILL_BYTES)
            } else {
                ("open_session", MAX_OPEN_BYTES)
            };
            if frame.len() > limit || json_cost(&frame[1..]) > MAX_CONTROL_COST {
                return Err("control message too long");
            }
            let message: Map<String, Value> =
                serde_json::from_slice(&frame[1..]).map_err(|_| "malformed control message")?;
            let op = message.get("op").and_then(Value::as_str);
            // Nothing else belongs to the end of a session.
            if op != Some(wanted) || (open && message.len() > 1) {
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

    /// Round 4 (G5): 64 KiB of tiny elements take a hundred times as much when
    /// parsed, and a page could send them one after the other.
    #[test]
    fn a_control_message_is_small_and_simple() {
        let control = |text: String| [&[TAG_CONTROL], text.as_bytes()].concat();
        let open = |rest: &str| control(format!(r#"{{"op":"open_session",{rest}}}"#));
        // A ticket for 16 profiles, all names as long as they may be, and what
        // a plugin may want to say itself.
        let ticket = "a".repeat(2_600);
        let largest = open(&format!(
            r#""ticket":"{ticket}","cols":500,"rows":200,"env":{{"TERM":"xterm","LANG":"C"}}"#
        ));
        let sent = check(&largest, false).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&sent[1..]).unwrap(),
            serde_json::from_slice::<Value>(&largest[1..]).unwrap()
        );
        let filled = |length: usize| {
            let rest = length - open(r#""ticket":"""#).len();
            open(&format!(r#""ticket":"{}""#, "a".repeat(rest)))
        };
        assert!(check(&filled(MAX_OPEN_BYTES), false).is_ok());
        for bomb in [
            filled(MAX_OPEN_BYTES + 1),
            open(&format!(r#""x":[{}0]"#, r#"{"":0},"#.repeat(1_000))),
            open(&format!(r#""x":[{}0]"#, "0,".repeat(1_000))),
        ] {
            assert_eq!(check(&bomb, false), Err("control message too long"));
        }

        let kill = |rest: &str| control(format!(r#"{{"op":"kill_session"{rest}}}"#));
        assert!(check(&kill(&" ".repeat(MAX_KILL_BYTES - 22)), true).is_ok());
        for (more, reason) in [
            (" ".repeat(MAX_KILL_BYTES), "control message too long"),
            (r#","x":1"#.into(), "control message not allowed"),
        ] {
            assert_eq!(check(&kill(&more), true), Err(reason));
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
