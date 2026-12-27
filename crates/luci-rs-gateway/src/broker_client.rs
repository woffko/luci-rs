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
}

impl UnixBrokerClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            in_flight: Arc::new(Semaphore::new(MAX_CONCURRENT_BROKER_REQUESTS)),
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
