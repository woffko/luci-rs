//! `luci-rs` unprivileged WebUI gateway daemon entrypoint (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use luci_rs_gateway::broker_client::UnixBrokerClient;
use luci_rs_gateway::config::GatewayConfig;
use luci_rs_gateway::routes::{build_redirect_router, build_router, AppState};
use luci_rs_gateway::serve::{serve_listener, ConnLimits};
use luci_rs_gateway::tls::TlsManager;
use luci_rs_gateway::ws_proxy::loopback_ws_addrs;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::signal::unix::{signal, SignalKind};
use tokio::task::JoinSet;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    // Take over the signals before anything else. The service runs as PID 1 of
    // its jail, where a signal without a handler is ignored: a stop that
    // arrived during start-up used to be lost and procd had to kill the
    // process after its timeout, and a certificate that was replaced meanwhile
    // stayed unused until the next reload.
    let sighup = signal(SignalKind::hangup()).ok();
    let mut sigterm = signal(SignalKind::terminate()).ok();

    let cfg = match GatewayConfig::from_args(std::env::args()) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(2);
        }
    };

    if cfg.generate_cert {
        match luci_rs_gateway::tls::generate_persistent(
            &cfg.tls_cert,
            &cfg.tls_key,
            &cfg.cert_names,
        ) {
            Ok(meta) => {
                info!(
                    cert = %cfg.tls_cert.display(),
                    fingerprint = %meta.sha256_fingerprint,
                    "created a self-signed TLS certificate"
                );
                return;
            }
            Err(e) => {
                error!("cannot create a TLS certificate: {e}");
                std::process::exit(1);
            }
        }
    }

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

    // Not a reason to refuse the start: an upgrade over a configuration with
    // an old value would leave the device without a web interface.
    if loopback_ws_addrs(&cfg.ttyd_upstream).is_none() {
        warn!(
            ttyd_upstream = %cfg.ttyd_upstream,
            "not a ws:// URL on 127.0.0.1, [::1] or localhost; terminal sessions will be refused"
        );
    }

    let broker = UnixBrokerClient::new(&cfg.broker_sock);
    let cert_meta = tls_mgr.as_ref().map(TlsManager::meta);
    let state = Arc::new(AppState::new(cfg.clone(), broker, cert_meta));
    let router = build_router(Arc::clone(&state));

    // SIGHUP hot-reloads menu.d, .lmo catalogs, and TLS cert/key (e.g. after `acme` or `apk add`).
    let reload_state = Arc::clone(&state);
    let reload_tls = tls_mgr.clone();
    tokio::spawn(async move {
        let Some(mut sighup) = sighup else {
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

    // Bind every listener before serving: a listener that cannot bind is a
    // start-up failure, reported through the exit status so that the service
    // manager (and the server-mode cutover check) sees it.
    let limits = ConnLimits::default();
    let mut listeners: JoinSet<&'static str> = JoinSet::new();

    if let (Some(addr), Some(mgr)) = (cfg.listen_https, tls_mgr) {
        let listener = bind_or_exit(addr, "HTTPS").await;
        info!(%addr, "luci-rs HTTPS (HTTP/2 + HTTP/1.1) listening");
        let r = router.clone();
        listeners.spawn(async move {
            serve_listener(listener, Some(mgr), r, limits).await;
            "HTTPS"
        });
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
        };
        let listener = bind_or_exit(addr, "HTTP").await;
        listeners.spawn(async move {
            serve_listener(listener, None, http_router, limits).await;
            "HTTP"
        });
    }

    if listeners.is_empty() {
        error!("both --no-https and --no-http were specified; nothing to listen on");
        std::process::exit(2);
    }

    // Wait for Ctrl-C / SIGTERM cleanly. A listener task never returns on its
    // own; if one ends (panic), exit non-zero instead of running without it.
    tokio::select! {
        _ = tokio::signal::ctrl_c() => { info!("shutting down on SIGINT"); }
        _ = async {
            if let Some(ref mut s) = sigterm {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => { info!("shutting down on SIGTERM"); }
        ended = listeners.join_next() => {
            match ended {
                Some(Ok(name)) => error!("{name} listener stopped unexpectedly"),
                Some(Err(e)) => error!("listener task failed: {e}"),
                None => error!("no listener is running"),
            }
            std::process::exit(1);
        }
    }
    listeners.abort_all();
}

async fn bind_or_exit(addr: SocketAddr, name: &str) -> TcpListener {
    match TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(e) => {
            error!(%addr, "failed to bind {name} listener: {e}");
            std::process::exit(1);
        }
    }
}
