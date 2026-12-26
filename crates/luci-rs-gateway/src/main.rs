//! `luci-rs` unprivileged WebUI gateway daemon entrypoint (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use axum::extract::connect_info::ConnectInfo;
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoHttpBuilder;
use hyper_util::service::TowerToHyperService;
use luci_rs_gateway::broker_client::UnixBrokerClient;
use luci_rs_gateway::config::GatewayConfig;
use luci_rs_gateway::routes::{build_redirect_router, build_router, AppState};
use luci_rs_gateway::security::RequestScheme;
use luci_rs_gateway::tls::TlsManager;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::Semaphore;
use tower::ServiceExt;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

const MAX_CONCURRENT_TLS_CONNS: usize = 128;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg = match GatewayConfig::from_args(std::env::args()) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(2);
        }
    };

    let tls_mgr = if cfg.listen_https.is_some() {
        match TlsManager::load_or_generate(&cfg.tls_cert, &cfg.tls_key) {
            Ok(mgr) => Some(mgr),
            Err(e) => {
                error!("failed to initialize TLS: {e}");
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let broker = UnixBrokerClient::new(&cfg.broker_sock);
    let cert_meta = tls_mgr.as_ref().map(TlsManager::meta);
    let state = Arc::new(AppState::new(cfg.clone(), broker, cert_meta));
    let router = build_router(Arc::clone(&state));

    // SIGHUP hot-reloads menu.d, .lmo catalogs, and TLS cert/key (e.g. after `acme` or `apk add`).
    let reload_state = Arc::clone(&state);
    let reload_tls = tls_mgr.clone();
    tokio::spawn(async move {
        let Ok(mut sighup) = signal(SignalKind::hangup()) else {
            return;
        };
        while sighup.recv().await.is_some() {
            info!("received SIGHUP; reloading menu.d, i18n, and TLS state");
            let next_meta = reload_tls.as_ref().and_then(|t| match t.reload() {
                Ok(m) => Some(m),
                Err(e) => {
                    warn!("TLS reload failed (keeping previous cert): {e}");
                    None
                }
            });
            reload_state.reload_metadata(next_meta);
        }
    });

    let mut handles = Vec::new();

    if let (Some(addr), Some(mgr)) = (cfg.listen_https, tls_mgr) {
        let r = router.clone();
        handles.push(tokio::spawn(async move {
            if let Err(e) = serve_https(addr, mgr, r).await {
                error!(%addr, "HTTPS listener error: {e}");
            }
        }));
    }

    if let Some(addr) = cfg.listen_http {
        let http_router = if cfg.redirect_http_to_https {
            if let Some(https_addr) = cfg.listen_https {
                info!(%addr, target_port = https_addr.port(), "HTTP -> HTTPS redirect listener");
                build_redirect_router(https_addr.port(), cfg.allowed_hosts.clone())
            } else {
                router.clone()
            }
        } else {
            info!(%addr, "plain HTTP listener enabled");
            router.clone()
        }
        // Requests on this listener arrived without TLS.
        .layer(axum::Extension(RequestScheme::Http));

        handles.push(tokio::spawn(async move {
            match TcpListener::bind(addr).await {
                Ok(listener) => {
                    if let Err(e) = axum::serve(
                        listener,
                        http_router.into_make_service_with_connect_info::<SocketAddr>(),
                    )
                    .await
                    {
                        error!(%addr, "HTTP server error: {e}");
                    }
                }
                Err(e) => error!(%addr, "failed to bind HTTP listener: {e}"),
            }
        }));
    }

    if handles.is_empty() {
        error!("both --no-https and --no-http were specified; nothing to listen on");
        std::process::exit(2);
    }

    // Wait for Ctrl-C / SIGTERM cleanly.
    let mut sigterm = signal(SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => { info!("shutting down on SIGINT"); }
        _ = async {
            if let Some(ref mut s) = sigterm {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => { info!("shutting down on SIGTERM"); }
    }
    for h in handles {
        h.abort();
    }
}

async fn serve_https(addr: SocketAddr, tls_mgr: TlsManager, router: Router) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    info!(%addr, "luci-rs HTTPS (HTTP/2 + HTTP/1.1) listening");
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TLS_CONNS));

    loop {
        let (tcp, peer) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
            break;
        };
        let acceptor = tls_mgr.acceptor();
        let app = router.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let tls_stream = match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                acceptor.accept(tcp),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    warn!(%peer, "TLS handshake failed: {e}");
                    return;
                }
                Err(_) => {
                    warn!(%peer, "TLS handshake timed out");
                    return;
                }
            };

            let svc = TowerToHyperService::new(app.map_request(
                move |mut req: axum::http::Request<hyper::body::Incoming>| {
                    req.extensions_mut().insert(ConnectInfo(peer));
                    req.extensions_mut().insert(RequestScheme::Https);
                    req
                },
            ));
            let io = TokioIo::new(tls_stream);
            if let Err(e) = AutoHttpBuilder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(io, svc)
                .await
            {
                warn!(%peer, "HTTPS connection error: {e}");
            }
        });
    }
    Ok(())
}
