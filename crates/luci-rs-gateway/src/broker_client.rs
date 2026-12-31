//! Async client to the privileged `luci-rs-broker` Unix domain socket.
//!
//! The broker takes a limited number of requests at a time. Requests that come
//! with the cookie of a live session have most of the places here; those of
//! strangers have a few of their own. So however many there are of the latter,
//! an operator who is signed in is not behind them, and the log-in form is not
//! behind cookies that somebody has made up.

use crate::gate::{SessionKey, MAX_PROOFS};
use crate::security::sha256_bytes;
use crate::slots::Queue;
use luci_rs_broker::protocol::{BrokerRequest, BrokerResponse, MAX_IPC_REQUEST_BYTES};
use luci_rs_broker::server::BrokerEngine;
use luci_rs_broker::ubus_bridge::UbusTransport;
use serde_json::Value;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::pin::{pin, Pin};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// Longer than the broker's own request deadline (130 s), which in turn is
/// longer than the longest command it runs (120 s).
const BROKER_IO_TIMEOUT: Duration = Duration::from_secs(140);
/// Maximum NDJSON response line accepted from the broker. The broker caps
/// command output at 16 MiB; JSON escaping adds to that.
const MAX_BROKER_RESPONSE_BYTES: usize = 24 * 1024 * 1024;

/// Requests the gateway sends to the broker at the same time: 18 of sessions
/// and 10 of [`Strangers`]. The broker drops connections beyond its own limit
/// (32), which would turn a burst of one page (several dozen parallel reads)
/// into random failures; requests above these numbers wait for a free place
/// instead.
const SESSION_PLACES: usize = 18;
/// For each kind of stranger. The broker has the answer to a made-up cookie at
/// hand, and rpcd checks one password after the other: more places would not
/// make them faster.
const STRANGER_PLACES: usize = 2;
/// More than the two log-ins that the broker has in progress for one address:
/// it refuses the next ones of that address at once, so they hold nobody up.
const LOG_IN_PLACES: usize = 4;
/// Strangers of one kind that may wait. As many as there can be connections
/// (128 for each listener): when the queue is full, somebody has several
/// requests in it, and a client with a single one does not have to leave.
const STRANGER_QUEUE: usize = 256;
/// How long a stranger waits for its turn.
const STRANGER_WAIT: Duration = Duration::from_secs(10);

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

tokio::task_local! {
    /// The client whose request is being handled.
    static CLIENT: IpAddr;
}

/// Handles a request of `client`. The broker client then knows whom it asks
/// for, so that one client cannot fill a queue at the cost of the others.
pub(crate) async fn on_behalf_of<F: Future>(client: IpAddr, handling: F) -> F::Output {
    CLIENT.scope(client, handling).await
}

/// Cookies of sessions that the broker has confirmed.
///
/// Says which places a request waits for and nothing about its rights, so an
/// entry has no time limit: an operator who comes back after an hour is not
/// put behind strangers. Holds hashes only. Entries come from answers of the
/// broker, never from a request alone.
#[derive(Debug, Default)]
struct KnownSessions(Mutex<HashMap<SessionKey, Instant>>);

impl KnownSessions {
    fn lock(&self) -> MutexGuard<'_, HashMap<SessionKey, Instant>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn knows(&self, session: &SessionKey) -> bool {
        let mut known = self.lock();
        let used = known.get_mut(session);
        used.map(|at| *at = Instant::now()).is_some()
    }

    /// Takes the place of the one that has not been used for longest.
    fn learn(&self, session: SessionKey) {
        let mut known = self.lock();
        if known.len() >= MAX_PROOFS && !known.contains_key(&session) {
            let oldest = known.iter().min_by_key(|(_, at)| **at).map(|(key, _)| *key);
            if let Some(key) = oldest {
                known.remove(&key);
            }
        }
        known.insert(session, Instant::now());
    }

    fn forget(&self, session: &SessionKey) {
        self.lock().remove(session);
    }
}

/// The places for requests that anybody can send. Each kind has its own, so
/// that a flood of one does not keep the others out, and nobody holds one
/// while waiting for another.
#[derive(Debug)]
struct Strangers {
    /// With a cookie that the broker has not confirmed.
    cookies: Lane,
    log_ins: Lane,
    /// Without a cookie: whether the broker is there, and the language of the
    /// log-in page. One of each is asked for all who want to know.
    open: Lane,
    /// What a certificate authority asks for.
    challenges: Lane,
}

#[derive(Debug)]
struct Lane {
    places: Arc<Semaphore>,
    queue: Queue,
}

impl Lane {
    fn new(places: usize) -> Self {
        Self {
            places: Arc::new(Semaphore::new(places)),
            queue: Queue::new(STRANGER_QUEUE),
        }
    }

    /// `None` when too many wait or it takes too long.
    async fn place(&self) -> Option<OwnedSemaphorePermit> {
        let client = CLIENT.try_with(|client| *client);
        let client = client.unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        let turn = Arc::clone(&self.places).acquire_owned();
        let place = tokio::time::timeout(STRANGER_WAIT, self.queue.wait(client, turn));
        place.await.ok()??.ok()
    }
}

/// The cookie in a request. Names every request, so that a new one is not
/// forgotten here.
fn cookie_of(req: &BrokerRequest) -> Option<&str> {
    use BrokerRequest as R;
    match req {
        R::Ping | R::Login { .. } | R::GetUiLanguage | R::AcmeChallenge { .. } => None,
        R::Logout { cookie, .. }
        | R::SessionInfo { cookie, .. }
        | R::ListSessions { cookie }
        | R::RevokeSession { cookie, .. }
        | R::VerifyPassword { cookie, .. }
        | R::AppRpc { cookie, .. }
        | R::ApproveConfirm { cookie, .. }
        | R::AuthorizePlugin { cookie, .. }
        | R::IssuePluginWsTicket { cookie, .. }
        | R::UciPending { cookie }
        | R::UciApply { cookie, .. }
        | R::UciConfirm { cookie, .. }
        | R::UciRevert { cookie, .. }
        | R::CgiExec { cookie, .. }
        | R::InspectBackup { cookie, .. }
        | R::AuthorizeWs { cookie, .. }
        | R::AuthorizePluginWs { cookie, .. }
        | R::AuthorizeDownload { cookie, .. }
        | R::ReadDownloadChunk { cookie, .. }
        | R::UploadBegin { cookie, .. }
        | R::UploadChunk { cookie, .. }
        | R::UploadFinish { cookie, .. }
        | R::UploadAbort { cookie, .. }
        | R::GetTheme { cookie }
        | R::SetTheme { cookie, .. }
        | R::RunConfiguredCommand { cookie, .. }
        | R::FilterMenuRoutes { cookie }
        | R::GetDhcpBackend { cookie }
        | R::GetServerMode { cookie }
        | R::SetServerMode { cookie, .. }
        | R::GetTlsStatus { cookie }
        | R::ApplyTlsCert { cookie, .. }
        | R::SetServerConfig { cookie, .. } => Some(cookie),
    }
}

fn runs_command(req: &BrokerRequest) -> bool {
    matches!(
        req,
        BrokerRequest::CgiExec { .. } | BrokerRequest::RunConfiguredCommand { .. }
    )
}

/// What an answer to a request says about a session.
#[derive(Debug, Clone, Copy)]
enum News {
    /// Success begins the session named in the answer.
    LogIn,
    /// Success ends the session.
    LogOut,
    /// Success means that the session is alive.
    Alive,
    /// 401 is about the password.
    Password,
    Other,
}

impl News {
    fn of(req: &BrokerRequest) -> Self {
        match req {
            BrokerRequest::Login { .. } => Self::LogIn,
            BrokerRequest::Logout { .. } => Self::LogOut,
            BrokerRequest::SessionInfo { .. } => Self::Alive,
            BrokerRequest::VerifyPassword { .. } => Self::Password,
            _ => Self::Other,
        }
    }
}

/// Production Unix-socket NDJSON client (`luci-rs` -> `luci-rs-broker`).
#[derive(Debug, Clone)]
pub struct UnixBrokerClient {
    socket_path: PathBuf,
    /// Places for requests of sessions; shared by every clone, like the rest.
    sessions: Arc<Semaphore>,
    strangers: Arc<Strangers>,
    known: Arc<KnownSessions>,
    /// Places for running commands; shared by every clone.
    commands: Arc<Semaphore>,
    command_wait: Duration,
}

impl UnixBrokerClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            sessions: Arc::new(Semaphore::new(SESSION_PLACES)),
            strangers: Arc::new(Strangers {
                cookies: Lane::new(STRANGER_PLACES),
                log_ins: Lane::new(LOG_IN_PLACES),
                open: Lane::new(STRANGER_PLACES),
                challenges: Lane::new(STRANGER_PLACES),
            }),
            known: Arc::default(),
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

        let session = cookie_of(&req).map(|cookie| sha256_bytes(cookie.as_bytes()));
        let news = News::of(&req);
        let lane = self.lane(&req, session.as_ref());
        drop(req);

        let answer = match lane {
            None => {
                // Held until the answer is read. The wait counts against the
                // caller's deadline. The semaphore is never closed.
                let place = Arc::clone(&self.sessions).acquire_owned().await;
                let place = place.map_err(std::io::Error::other)?;
                self.ask_beside(place, line).await?
            }
            Some(lane) => {
                let Some(place) = lane.place().await else {
                    return Ok(BrokerResponse::err(
                        503,
                        "too many requests in progress; try again",
                    ));
                };
                self.ask_beside(place, line).await?
            }
        };
        self.learn_from(&answer, news, session);
        Ok(answer)
    }

    /// Asks in a task of its own: the broker finishes a request also when
    /// nobody waits for the answer any more, and until then it has its place.
    /// It is told that the client has left, which stops a command and lets a
    /// log-in make no session.
    async fn ask_beside(
        &self,
        place: OwnedSemaphorePermit,
        line: Vec<u8>,
    ) -> Result<BrokerResponse, BrokerClientError> {
        let socket_path = self.socket_path.clone();
        let (_waits, left) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _place = place;
            let left = async { drop(left.await) };
            let answer = ask_for(&socket_path, &line, left);
            tokio::time::timeout(BROKER_IO_TIMEOUT, answer).await
        });
        let answer = task.await.map_err(std::io::Error::other)?;
        answer.map_err(|_| BrokerClientError::Timeout)?
    }

    /// Where a request of a stranger waits; `None` for that of a session.
    fn lane(&self, req: &BrokerRequest, session: Option<&SessionKey>) -> Option<&Lane> {
        match session {
            // A command can take two minutes. It comes from the gate, which
            // has asked for the session before.
            _ if runs_command(req) => None,
            Some(session) if self.known.knows(session) => None,
            Some(_) => Some(&self.strangers.cookies),
            None if matches!(req, BrokerRequest::Login { .. }) => Some(&self.strangers.log_ins),
            None if matches!(req, BrokerRequest::AcmeChallenge { .. }) => {
                Some(&self.strangers.challenges)
            }
            None => Some(&self.strangers.open),
        }
    }

    fn learn_from(&self, answer: &BrokerResponse, news: News, session: Option<SessionKey>) {
        if let (News::LogIn, true) = (news, answer.ok) {
            let cookie = answer.result.as_ref().and_then(|r| r.get("cookie"));
            if let Some(cookie) = cookie.and_then(Value::as_str) {
                self.known.learn(sha256_bytes(cookie.as_bytes()));
            }
        }
        let Some(session) = session else {
            return;
        };
        match news {
            News::Alive if answer.ok => self.known.learn(session),
            News::LogOut if answer.ok => self.known.forget(&session),
            News::Password => {}
            _ if answer.status == 401 => self.known.forget(&session),
            _ => {}
        }
    }
}

/// Sends one request line and reads the answer. The client may leave before
/// that is there. The broker sees it by the end of what it can read; the answer
/// is awaited all the same.
async fn ask_for(
    socket_path: &Path,
    line: &[u8],
    left: impl Future<Output = ()>,
) -> Result<BrokerResponse, BrokerClientError> {
    let (reader, mut writer) = UnixStream::connect(socket_path).await?.into_split();
    writer.write_all(line).await?;
    let mut answer = pin!(read_answer(reader));
    tokio::select! {
        answer = &mut answer => return answer,
        () = left => drop(writer),
    }
    answer.await
}

async fn read_answer(stream: impl AsyncRead + Unpin) -> Result<BrokerResponse, BrokerClientError> {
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
    Ok(serde_json::from_slice(&resp_buf)?)
}

impl BrokerClient for UnixBrokerClient {
    fn send<'a>(
        &'a self,
        req: BrokerRequest,
    ) -> BoxFuture<'a, Result<BrokerResponse, BrokerClientError>> {
        Box::pin(async move {
            let _command = if runs_command(&req) {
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
            connection: None,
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
        let (client, path) = broker("luci-rs-queue", Duration::from_millis(300));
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
        assert!(took < Duration::from_millis(270), "{took:?}");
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

    fn session_info(cookie: &str) -> BrokerRequest {
        BrokerRequest::SessionInfo {
            cookie: cookie.to_owned(),
            touch: false,
        }
    }

    fn key(cookie: &str) -> SessionKey {
        sha256_bytes(cookie.as_bytes())
    }

    /// Round 4 (G2): the broker finishes a request also when the client has
    /// left. A stranger who asks and leaves gets no further places by that.
    #[tokio::test]
    async fn a_stranger_who_leaves_keeps_the_place_until_the_broker_is_done() {
        let path = std::env::temp_dir().join(format!("luci-rs-left-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).expect("bind");
        let client = UnixBrokerClient::new(&path);
        for n in 0..10 {
            let asked = client.send(session_info(&format!("{n:02x}")));
            assert!(tokio::time::timeout(Duration::from_millis(20), asked)
                .await
                .is_err());
        }
        let mut taken = Vec::new();
        while let Ok(Ok((stream, _))) =
            tokio::time::timeout(Duration::from_millis(50), listener.accept()).await
        {
            taken.push(stream);
        }
        assert_eq!(taken.len(), STRANGER_PLACES);
        assert!(client.strangers.cookies.queue.is_empty());
        // The broker is done with one: the next one gets there.
        taken.pop();
        let next = client.send(session_info("aa"));
        let (_, accepted) = tokio::join!(
            tokio::time::timeout(Duration::from_millis(50), next),
            listener.accept()
        );
        accepted.expect("the next request");
        let _ = std::fs::remove_file(path);
    }

    /// So does a session: pages that ask and leave, or are reloaded while rpcd
    /// is slow, would fill the broker, which then turns everybody away. The
    /// broker is told that nobody waits.
    #[tokio::test]
    async fn a_session_that_leaves_keeps_the_place_and_the_broker_is_told() {
        let path = std::env::temp_dir().join(format!("luci-rs-gone-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).expect("bind");
        let client = UnixBrokerClient::new(&path);
        client.known.learn(key("aa"));
        for _ in 0..2 * SESSION_PLACES {
            let asked = client.send(session_info("aa"));
            assert!(tokio::time::timeout(Duration::from_millis(5), asked)
                .await
                .is_err());
        }
        let mut taken = Vec::new();
        while let Ok(Ok((stream, _))) =
            tokio::time::timeout(Duration::from_millis(50), listener.accept()).await
        {
            taken.push(stream);
        }
        assert_eq!(taken.len(), SESSION_PLACES);
        for stream in &mut taken {
            let mut sent = String::new();
            let read = stream.read_to_string(&mut sent);
            let read = tokio::time::timeout(Duration::from_secs(5), read).await;
            read.expect("the end of the request").expect("request");
            assert!(sent.ends_with('\n'), "{sent}");
        }
        let _ = std::fs::remove_file(path);
    }

    /// The broker refuses the third log-in in progress of one address at once.
    /// It has to get to see it: the log-ins of one client would otherwise wait
    /// in front of everybody else's.
    #[tokio::test]
    async fn log_ins_of_one_client_do_not_hold_up_another() {
        let path = std::env::temp_dir().join(format!("luci-rs-logins-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).expect("bind");
        let password = Duration::from_millis(400);
        let busy = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let busy = Arc::clone(&busy);
                tokio::spawn(async move {
                    let mut stream = BufReader::new(stream);
                    let mut line = String::new();
                    stream.read_line(&mut line).await.expect("request");
                    let flood = line.contains("198.51.100.66");
                    let mut answer = &b"{\"ok\":false,\"status\":429}\n"[..];
                    if !flood || busy.fetch_add(1, Ordering::SeqCst) < 2 {
                        tokio::time::sleep(password).await;
                        answer = b"{\"ok\":true,\"status\":200}\n";
                    }
                    if flood {
                        busy.fetch_sub(1, Ordering::SeqCst);
                    }
                    let _ = stream.get_mut().write_all(answer).await;
                });
            }
        });
        let client = UnixBrokerClient::new(&path);
        let log_in = |ip: &str| {
            client.send(BrokerRequest::Login {
                username: "guest".into(),
                password: "pw".into(),
                client_ip: ip.into(),
                user_agent: String::new(),
            })
        };
        let flood = futures_util::future::join_all((0..32).map(|_| log_in("198.51.100.66")));
        let other = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let asked = tokio::time::Instant::now();
            let answer = log_in("192.0.2.1").await.expect("answer");
            (answer.status, asked.elapsed())
        };
        let (_, (status, took)) = tokio::join!(flood, other);
        assert_eq!(status, 200);
        assert!(took < 2 * password, "{took:?}");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn the_broker_says_which_sessions_are_known() {
        let client = UnixBrokerClient::new("/nonexistent");
        let is_stranger = |cookie: &str, req: BrokerRequest| {
            assert_eq!(cookie_of(&req), Some(cookie));
            client.lane(&req, Some(&key(cookie))).is_some()
        };
        let theme = |cookie: &str| BrokerRequest::GetTheme {
            cookie: cookie.to_owned(),
        };
        let tell = |answer: BrokerResponse, req: BrokerRequest| {
            let session = cookie_of(&req).map(key);
            client.learn_from(&answer, News::of(&req), session);
        };
        let gone = || BrokerResponse::err(401, "session expired or invalid");
        let fine = || BrokerResponse::ok(Value::Null);
        let logout = |cookie: &str| BrokerRequest::Logout {
            cookie: cookie.to_owned(),
            csrf: String::new(),
        };
        let password = |cookie: &str| BrokerRequest::VerifyPassword {
            cookie: cookie.to_owned(),
            csrf: String::new(),
            password: String::new(),
            client_ip: String::new(),
        };

        // A log-in, and the answer to the question for a session.
        let login = BrokerRequest::Login {
            username: String::new(),
            password: String::new(),
            client_ip: String::new(),
            user_agent: String::new(),
        };
        assert!(is_stranger("aa", theme("aa")));
        tell(
            BrokerResponse::ok(serde_json::json!({ "cookie": "aa" })),
            login,
        );
        tell(fine(), session_info("bb"));
        for cookie in ["aa", "bb"] {
            assert!(!is_stranger(cookie, theme(cookie)));
        }
        // "ok" to a log-out does not say that there was a session.
        tell(fine(), logout("cc"));
        assert!(is_stranger("cc", theme("cc")));
        // Neither a wrong password nor a broker in trouble ends a session.
        tell(gone(), password("aa"));
        tell(BrokerResponse::err(502, "rpcd did not answer"), theme("aa"));
        assert!(!is_stranger("aa", theme("aa")));
        tell(fine(), logout("aa"));
        tell(gone(), theme("bb"));
        for cookie in ["aa", "bb"] {
            assert!(is_stranger(cookie, theme(cookie)));
        }
        // Not in the way of strangers for as long as it runs.
        assert!(client.lane(&command(0), Some(&key(""))).is_none());

        // The memory is bounded, and who is active stays in it.
        tell(fine(), session_info("aa"));
        for n in 0..2 * MAX_PROOFS {
            tell(fine(), session_info(&format!("{n:08x}")));
            assert!(client.known.knows(&key("aa")));
        }
        assert_eq!(client.known.lock().len(), MAX_PROOFS);
    }
}
