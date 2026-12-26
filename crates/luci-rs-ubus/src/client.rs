//! Async native `ubus` client over Unix domain socket.

use crate::blob::{
    decode_table, encode_table, parse_container, BlobError, MsgBuilder, ATTR_DATA, ATTR_LEN_MASK,
    ATTR_METHOD, ATTR_OBJID, ATTR_OBJPATH, ATTR_STATUS, MAX_MSG_LEN, MSG_DATA, MSG_HELLO,
    MSG_INVOKE, MSG_LOOKUP, MSG_STATUS,
};
use serde_json::{Map, Value};
use std::path::Path;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::time::Instant;

pub const DEFAULT_SOCKET: &str = "/var/run/ubus/ubus.sock";
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// `UBUS_STATUS_NOT_FOUND` (`enum ubus_msg_status`).
pub const STATUS_NOT_FOUND: i32 = 4;
/// `UBUS_STATUS_PERMISSION_DENIED` (`enum ubus_msg_status`).
pub const STATUS_PERMISSION_DENIED: i32 = 6;

/// Maximum non-status frames accepted during a single RPC call to prevent
/// an infinite receive loop from a misbehaving peer.
const MAX_FRAMES_PER_CALL: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Lookup,
    Invoke,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("ubus {phase:?} {call:?}: status {code}")]
pub struct StatusError {
    pub code: i32,
    pub phase: Phase,
    pub call: String,
}

#[derive(Debug, Error)]
pub enum UbusError {
    #[error("ubus I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ubus blob error: {0}")]
    Blob(#[from] BlobError),
    #[error("ubus operation timed out")]
    Timeout,
    #[error("ubus protocol error: {0}")]
    Protocol(String),
    #[error(transparent)]
    Status(#[from] StatusError),
}

#[derive(Debug, Clone, Copy)]
struct Header {
    typ: u8,
    seq: u16,
    peer: u32,
}

/// Async ubus client connected to a `ubusd` Unix socket.
#[derive(Debug)]
pub struct Client {
    stream: UnixStream,
    local_id: u32,
    seq: u16,
}

impl Client {
    /// Connects to `socket` and completes the initial `MSG_HELLO` handshake
    /// within `timeout`.
    pub async fn connect(socket: impl AsRef<Path>, timeout: Duration) -> Result<Self, UbusError> {
        let deadline = Instant::now() + timeout;
        let stream = tokio::time::timeout_at(deadline, UnixStream::connect(socket.as_ref()))
            .await
            .map_err(|_| UbusError::Timeout)??;
        let mut client = Self {
            stream,
            local_id: 0,
            seq: 0,
        };
        let (hdr, _body) = client.read_message(deadline).await?;
        if hdr.typ != MSG_HELLO {
            return Err(UbusError::Protocol(format!(
                "expected MSG_HELLO (0), got {}",
                hdr.typ
            )));
        }
        client.local_id = hdr.peer;
        Ok(client)
    }

    pub fn local_id(&self) -> u32 {
        self.local_id
    }

    /// Resolves an object path (e.g. `"session"`, `"uci"`) to its numeric id.
    pub async fn lookup(&mut self, name: &str, timeout: Duration) -> Result<u32, UbusError> {
        let deadline = Instant::now() + timeout;
        let mut builder = MsgBuilder::new();
        builder.put_string(ATTR_OBJPATH, name)?;
        let req_seq = self
            .send_message(MSG_LOOKUP, 0, &builder.finish()?, deadline)
            .await?;

        let mut found: Option<u32> = None;
        for _ in 0..MAX_FRAMES_PER_CALL {
            let (hdr, body) = self.read_message(deadline).await?;
            if hdr.seq != req_seq {
                continue;
            }
            match hdr.typ {
                MSG_DATA => {
                    for attr in parse_container(&body)? {
                        if attr.id == ATTR_OBJID && attr.payload.len() >= 4 {
                            found = Some(u32::from_be_bytes([
                                attr.payload[0],
                                attr.payload[1],
                                attr.payload[2],
                                attr.payload[3],
                            ]));
                        }
                    }
                }
                MSG_STATUS => {
                    let code = parse_status_code(&body)?;
                    if code != 0 {
                        return Err(UbusError::Status(StatusError {
                            code,
                            phase: Phase::Lookup,
                            call: name.to_owned(),
                        }));
                    }
                    return found.ok_or_else(|| {
                        UbusError::Status(StatusError {
                            code: STATUS_NOT_FOUND,
                            phase: Phase::Lookup,
                            call: name.to_owned(),
                        })
                    });
                }
                other => {
                    return Err(UbusError::Protocol(format!(
                        "unexpected message type {other} during lookup"
                    )));
                }
            }
        }
        Err(UbusError::Protocol(
            "exceeded frame limit during lookup".into(),
        ))
    }

    /// Invokes `method` on `obj_id` with `args` encoded as a blobmsg table.
    pub async fn invoke(
        &mut self,
        obj_id: u32,
        method: &str,
        args: &Map<String, Value>,
        timeout: Duration,
    ) -> Result<Map<String, Value>, UbusError> {
        let deadline = Instant::now() + timeout;
        let encoded_args = if args.is_empty() {
            Vec::new()
        } else {
            encode_table(args)?
        };
        let mut builder = MsgBuilder::new();
        builder.put_u32(ATTR_OBJID, obj_id)?;
        builder.put_string(ATTR_METHOD, method)?;
        builder.put(ATTR_DATA, false, &encoded_args)?;
        let req_seq = self
            .send_message(MSG_INVOKE, 0, &builder.finish()?, deadline)
            .await?;

        let mut result: Option<Map<String, Value>> = None;
        for _ in 0..MAX_FRAMES_PER_CALL {
            let (hdr, body) = self.read_message(deadline).await?;
            if hdr.seq != req_seq {
                continue;
            }
            match hdr.typ {
                MSG_DATA => {
                    for attr in parse_container(&body)? {
                        if attr.id == ATTR_DATA {
                            result = Some(decode_table(attr.payload)?);
                        }
                    }
                }
                MSG_STATUS => {
                    let code = parse_status_code(&body)?;
                    if code != 0 {
                        return Err(UbusError::Status(StatusError {
                            code,
                            phase: Phase::Invoke,
                            call: method.to_owned(),
                        }));
                    }
                    return Ok(result.unwrap_or_default());
                }
                other => {
                    return Err(UbusError::Protocol(format!(
                        "unexpected message type {other} during invoke"
                    )));
                }
            }
        }
        Err(UbusError::Protocol(
            "exceeded frame limit during invoke".into(),
        ))
    }

    /// Convenience helper: connects, looks up `object`, invokes `method`, and closes.
    pub async fn call(
        socket: impl AsRef<Path>,
        object: &str,
        method: &str,
        args: &Map<String, Value>,
        timeout: Duration,
    ) -> Result<Map<String, Value>, UbusError> {
        let deadline = Instant::now() + timeout;
        let rem = || deadline.saturating_duration_since(Instant::now());
        let mut client = Self::connect(socket, rem()).await?;
        let obj_id = client.lookup(object, rem()).await?;
        client.invoke(obj_id, method, args, rem()).await
    }

    async fn send_message(
        &mut self,
        typ: u8,
        peer: u32,
        body: &[u8],
        deadline: Instant,
    ) -> Result<u16, UbusError> {
        if body.len() > MAX_MSG_LEN {
            return Err(UbusError::Blob(BlobError::MessageTooLarge(body.len())));
        }
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let mut frame = Vec::with_capacity(8 + body.len());
        frame.push(0); // version
        frame.push(typ);
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&peer.to_be_bytes());
        frame.extend_from_slice(body);

        tokio::time::timeout_at(deadline, self.stream.write_all(&frame))
            .await
            .map_err(|_| UbusError::Timeout)??;
        Ok(seq)
    }

    async fn read_message(&mut self, deadline: Instant) -> Result<(Header, Vec<u8>), UbusError> {
        let mut hb = [0u8; 8];
        tokio::time::timeout_at(deadline, self.stream.read_exact(&mut hb))
            .await
            .map_err(|_| UbusError::Timeout)??;
        if hb[0] != 0 {
            return Err(UbusError::Protocol(format!(
                "unsupported ubus version {}",
                hb[0]
            )));
        }
        let hdr = Header {
            typ: hb[1],
            seq: u16::from_be_bytes([hb[2], hb[3]]),
            peer: u32::from_be_bytes([hb[4], hb[5], hb[6], hb[7]]),
        };

        let mut lb = [0u8; 4];
        tokio::time::timeout_at(deadline, self.stream.read_exact(&mut lb))
            .await
            .map_err(|_| UbusError::Timeout)??;
        let raw_len = (u32::from_be_bytes(lb) & ATTR_LEN_MASK) as usize;
        if !(4..=MAX_MSG_LEN).contains(&raw_len) {
            return Err(UbusError::Blob(BlobError::LengthOutOfBounds {
                got: raw_len,
                have: MAX_MSG_LEN,
            }));
        }
        let mut body = vec![0u8; raw_len];
        body[..4].copy_from_slice(&lb);
        if raw_len > 4 {
            tokio::time::timeout_at(deadline, self.stream.read_exact(&mut body[4..]))
                .await
                .map_err(|_| UbusError::Timeout)??;
        }
        Ok((hdr, body))
    }
}

fn parse_status_code(body: &[u8]) -> Result<i32, UbusError> {
    for attr in parse_container(body)? {
        if attr.id == ATTR_STATUS && attr.payload.len() >= 4 {
            return Ok(i32::from_be_bytes([
                attr.payload[0],
                attr.payload[1],
                attr.payload[2],
                attr.payload[3],
            ]));
        }
    }
    Err(UbusError::Protocol(
        "MSG_STATUS reply missing ATTR_STATUS".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::net::UnixListener;

    async fn write_frame(s: &mut UnixStream, typ: u8, seq: u16, peer: u32, body: &[u8]) {
        let mut frame = Vec::with_capacity(8 + body.len());
        frame.push(0);
        frame.push(typ);
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&peer.to_be_bytes());
        frame.extend_from_slice(body);
        s.write_all(&frame).await.expect("write");
    }

    async fn read_frame(s: &mut UnixStream) -> (u8, u16, Vec<u8>) {
        let mut hb = [0u8; 8];
        s.read_exact(&mut hb).await.expect("read hdr");
        let typ = hb[1];
        let seq = u16::from_be_bytes([hb[2], hb[3]]);
        let mut lb = [0u8; 4];
        s.read_exact(&mut lb).await.expect("read len");
        let raw_len = (u32::from_be_bytes(lb) & ATTR_LEN_MASK) as usize;
        let mut body = vec![0u8; raw_len];
        body[..4].copy_from_slice(&lb);
        if raw_len > 4 {
            s.read_exact(&mut body[4..]).await.expect("read body");
        }
        (typ, seq, body)
    }

    #[tokio::test]
    async fn fake_ubusd_lookup_and_invoke_and_phase_distinction() {
        let sock =
            std::env::temp_dir().join(format!("luci-rs-ubus-test-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind");

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.expect("accept");
            // 1. HELLO
            let hello = MsgBuilder::new().finish().expect("hello");
            write_frame(&mut s, MSG_HELLO, 0, 0x1234_5678, &hello).await;

            // 2. Lookup "session" -> id 77
            let (typ, seq, _body) = read_frame(&mut s).await;
            assert_eq!(typ, MSG_LOOKUP);
            let mut data = MsgBuilder::new();
            data.put_u32(ATTR_OBJID, 77).expect("objid");
            write_frame(&mut s, MSG_DATA, seq, 0, &data.finish().expect("d")).await;
            let mut st = MsgBuilder::new();
            st.put_u32(ATTR_STATUS, 0).expect("ok");
            write_frame(&mut s, MSG_STATUS, seq, 0, &st.finish().expect("s")).await;

            // 3. Invoke "access" -> {"access": true}
            let (typ, seq, _body) = read_frame(&mut s).await;
            assert_eq!(typ, MSG_INVOKE);
            let payload_map = json!({"access": true})
                .as_object()
                .cloned()
                .unwrap_or_default();
            let mut data = MsgBuilder::new();
            data.put(ATTR_DATA, false, &encode_table(&payload_map).expect("enc"))
                .expect("put data");
            write_frame(&mut s, MSG_DATA, seq, 0, &data.finish().expect("d")).await;
            let mut st = MsgBuilder::new();
            st.put_u32(ATTR_STATUS, 0).expect("ok");
            write_frame(&mut s, MSG_STATUS, seq, 0, &st.finish().expect("s")).await;

            // 4. Lookup "missing" -> STATUS_NOT_FOUND (Phase::Lookup)
            let (typ, seq, _body) = read_frame(&mut s).await;
            assert_eq!(typ, MSG_LOOKUP);
            let mut st = MsgBuilder::new();
            st.put_u32(ATTR_STATUS, STATUS_NOT_FOUND as u32)
                .expect("nf");
            write_frame(&mut s, MSG_STATUS, seq, 0, &st.finish().expect("s")).await;

            // 5. Invoke on 77 -> STATUS_NOT_FOUND (Phase::Invoke)
            let (typ, seq, _body) = read_frame(&mut s).await;
            assert_eq!(typ, MSG_INVOKE);
            let mut st = MsgBuilder::new();
            st.put_u32(ATTR_STATUS, STATUS_NOT_FOUND as u32)
                .expect("nf");
            write_frame(&mut s, MSG_STATUS, seq, 0, &st.finish().expect("s")).await;
        });

        let mut client = Client::connect(&sock, Duration::from_secs(2))
            .await
            .expect("connect");
        assert_eq!(client.local_id(), 0x1234_5678);

        let obj_id = client
            .lookup("session", Duration::from_secs(2))
            .await
            .expect("lookup");
        assert_eq!(obj_id, 77);

        let args = json!({"ubus_rpc_session": "abc"})
            .as_object()
            .cloned()
            .unwrap_or_default();
        let res = client
            .invoke(obj_id, "access", &args, Duration::from_secs(2))
            .await
            .expect("invoke");
        assert_eq!(res.get("access"), Some(&Value::Bool(true)));

        let err_lookup = client
            .lookup("missing", Duration::from_secs(2))
            .await
            .expect_err("lookup not found");
        assert!(matches!(
            err_lookup,
            UbusError::Status(StatusError {
                code: STATUS_NOT_FOUND,
                phase: Phase::Lookup,
                ..
            })
        ));

        let err_invoke = client
            .invoke(obj_id, "access", &args, Duration::from_secs(2))
            .await
            .expect_err("invoke not found");
        assert!(matches!(
            err_invoke,
            UbusError::Status(StatusError {
                code: STATUS_NOT_FOUND,
                phase: Phase::Invoke,
                ..
            })
        ));

        server.await.expect("server");
        let _ = std::fs::remove_file(&sock);
    }
}
