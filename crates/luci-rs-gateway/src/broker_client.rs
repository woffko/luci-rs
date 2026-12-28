//! Async client to the privileged `luci-rs-broker` Unix domain socket.

use luci_rs_broker::protocol::{BrokerRequest, BrokerResponse, MAX_IPC_REQUEST_BYTES};
use luci_rs_broker::server::BrokerEngine;
use luci_rs_broker::ubus_bridge::UbusTransport;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::Semaphore;

/// Longer than the broker's own request deadline (130 s), which in turn is
/// longer than the longest command it runs (120 s).
const BROKER_IO_TIMEOUT: Duration = Duration::from_secs(140);
/// Maximum NDJSON response line accepted from the broker. The broker caps
/// command output at 16 MiB; JSON escaping adds to that.
const MAX_BROKER_RESPONSE_BYTES: usize = 24 * 1024 * 1024;

/// Requests the gateway sends to the broker at the same time. The broker
/// drops connections beyond its own limit (32), which would turn a burst of
/// one page (several dozen parallel reads) into random failures; requests
/// above this number wait for a free place instead.
const MAX_CONCURRENT_BROKER_REQUESTS: usize = 24;

/// Commands the broker runs at the same time; it refuses the next one. A page
/// may ask for more at once (one for each graph of luci-app-statistics), so
/// the others wait here, where they hold no place of the requests above.
const MAX_RUNNING_COMMANDS: usize = 8;
/// How long a command waits for its turn. Together with the longest command
/// (120 s) less than the time after which a connection without any movement
/// is closed (150 s).
const COMMAND_WAIT: Duration = Duration::from_secs(25);

#[derive(Debug, Error)]
pub enum BrokerClientError {
    #[error("broker I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("broker request timed out")]
    Timeout,
    #[error("broker JSON codec error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("broker response exceeded size limit")]
    ResponseTooLarge,
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Abstract transport to `luci-rs-broker` (Unix socket in production, in-process in tests).
pub trait BrokerClient: Send + Sync + std::fmt::Debug + 'static {
    fn send<'a>(
        &'a self,
        req: BrokerRequest,
    ) -> BoxFuture<'a, Result<BrokerResponse, BrokerClientError>>;
}

/// Production Unix-socket NDJSON client (`luci-rs` -> `luci-rs-broker`).
#[derive(Debug, Clone)]
pub struct UnixBrokerClient {
    socket_path: PathBuf,
    /// Places for requests in flight; shared by every clone.
    in_flight: Arc<Semaphore>,
    /// Places for running commands; shared by every clone.
    commands: Arc<Semaphore>,
    command_wait: Duration,
}

impl UnixBrokerClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            in_flight: Arc::new(Semaphore::new(MAX_CONCURRENT_BROKER_REQUESTS)),
            commands: Arc::new(Semaphore::new(MAX_RUNNING_COMMANDS)),
            command_wait: COMMAND_WAIT,
        }
    }

    async fn exchange(&self, req: BrokerRequest) -> Result<BrokerResponse, BrokerClientError> {
        let mut line = serde_json::to_vec(&req)?;
        line.push(b'\n');
        // The broker refuses such a line as well, but it stops reading then:
        // the rest of the line fails with a broken pipe before the answer is
        // read.
        if line.len() > MAX_IPC_REQUEST_BYTES {
            return Ok(BrokerResponse::err(
                413,
                format!(
                    "the request is larger than {} KiB",
                    MAX_IPC_REQUEST_BYTES / 1024
                ),
            ));
        }

        // Held until the answer is read. The wait counts against the
        // caller's deadline. The semaphore is never closed.
        let _place = self.in_flight.acquire().await.map_err(|_| {
            BrokerClientError::Io(std::io::Error::other("broker client is shut down"))
        })?;

        let mut stream = UnixStream::connect(&self.socket_path).await?;
        stream.write_all(&line).await?;
        stream.flush().await?;

        let mut reader = BufReader::new(stream.take((MAX_BROKER_RESPONSE_BYTES + 1) as u64));
        let mut resp_buf = Vec::new();
        let n = reader.read_until(b'\n', &mut resp_buf).await?;
        if n == 0 {
            return Err(BrokerClientError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "broker closed connection without response",
            )));
        }
        if resp_buf.len() > MAX_BROKER_RESPONSE_BYTES {
            return Err(BrokerClientError::ResponseTooLarge);
        }
        let resp: BrokerResponse = serde_json::from_slice(&resp_buf)?;
        Ok(resp)
    }
}

impl BrokerClient for UnixBrokerClient {
    fn send<'a>(
        &'a self,
        req: BrokerRequest,
    ) -> BoxFuture<'a, Result<BrokerResponse, BrokerClientError>> {
        Box::pin(async move {
            let runs_command = matches!(
                req,
                BrokerRequest::CgiExec { .. } | BrokerRequest::RunConfiguredCommand { .. }
            );
            let _command = if runs_command {
                match tokio::time::timeout(self.command_wait, self.commands.acquire()).await {
                    Ok(place) => place.ok(),
                    Err(_) => {
                        return Ok(BrokerResponse::err(
                            503,
                            "too many commands are running; try again when one has finished",
                        ));
                    }
                }
            } else {
                None
            };
            tokio::time::timeout(BROKER_IO_TIMEOUT, self.exchange(req))
                .await
                .map_err(|_| BrokerClientError::Timeout)?
        })
    }
}

/// In-process adapter around `BrokerEngine<T>` for fast, deterministic gateway tests.
#[derive(Debug)]
pub struct InProcessBrokerClient<T: UbusTransport> {
    engine: Arc<BrokerEngine<T>>,
}

impl<T: UbusTransport> InProcessBrokerClient<T> {
    pub fn new(engine: Arc<BrokerEngine<T>>) -> Self {
        Self { engine }
    }
}

impl<T: UbusTransport + std::fmt::Debug> BrokerClient for InProcessBrokerClient<T> {
    fn send<'a>(
        &'a self,
        req: BrokerRequest,
    ) -> BoxFuture<'a, Result<BrokerResponse, BrokerClientError>> {
        Box::pin(async move { Ok(self.engine.handle(req).await) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn command(n: usize) -> BrokerRequest {
        BrokerRequest::CgiExec {
            cookie: String::new(),
            csrf: String::new(),
            app_id: "luci-app-statistics".into(),
            command: "/usr/bin/rrdtool".into(),
            args: vec![n.to_string()],
            timeout_secs: None,
        }
    }

    /// A broker whose commands take `runs`; it refuses the ninth at a time.
    fn broker(name: &str, runs: Duration) -> (UnixBrokerClient, PathBuf) {
        let path = std::env::temp_dir().join(format!("{name}-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).expect("bind");
        let running = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let running = Arc::clone(&running);
                tokio::spawn(async move {
                    let mut stream = BufReader::new(stream);
                    let mut line = String::new();
                    stream.read_line(&mut line).await.expect("request");
                    let mut answer = BrokerResponse::ok(serde_json::Value::Null);
                    if line.contains("rrdtool") {
                        if running.fetch_add(1, Ordering::SeqCst) >= 8 {
                            answer = BrokerResponse::err(503, "refused by the broker");
                        }
                        tokio::time::sleep(runs).await;
                        running.fetch_sub(1, Ordering::SeqCst);
                    }
                    let mut answer = serde_json::to_vec(&answer).expect("answer");
                    answer.push(b'\n');
                    let _ = stream.get_mut().write_all(&answer).await;
                });
            }
        });
        (UnixBrokerClient::new(&path), path)
    }

    /// Stock LuCI draws the graphs of a statistics page with one command
    /// each, all at once, and shows none when one of them is refused.
    #[tokio::test]
    async fn commands_wait_for_their_turn_and_hold_up_nothing_else() {
        let (client, path) = broker("luci-rs-queue", Duration::from_millis(100));
        let graphs = futures_util::future::join_all((0..40).map(|n| client.send(command(n))));
        let other = async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let asked = tokio::time::Instant::now();
            let cookie = String::new();
            let r = client.send(BrokerRequest::GetTheme { cookie }).await;
            (r.expect("answer").status, asked.elapsed())
        };
        let (answers, (status, took)) = tokio::join!(graphs, other);
        for answer in answers {
            assert_eq!(answer.expect("answer").status, 200);
        }
        assert_eq!(status, 200);
        assert!(took < Duration::from_millis(90), "{took:?}");
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn a_command_does_not_wait_for_ever() {
        let (mut client, path) = broker("luci-rs-wait", Duration::from_secs(5));
        client.command_wait = Duration::from_millis(50);
        let running = futures_util::future::join_all((0..8).map(|n| client.send(command(n))));
        let ninth = async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            client.send(command(8)).await.expect("answer")
        };
        tokio::select! {
            _ = running => panic!("the commands still run"),
            r = ninth => {
                assert_eq!(r.status, 503);
                assert!(r.error.expect("error").contains("too many commands"));
            }
        }
        let _ = std::fs::remove_file(path);
    }
}
