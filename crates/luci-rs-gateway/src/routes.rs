//! HTTP/2 + HTTP/1.1 Axum router for `luci-rs` gateway:
//! - Unified Host header validator & HTTP -> HTTPS redirector (zero open-redirect)
//! - Trusted App Shell, embedded themes, and null-origin per-app Sandbox containers
//! - Auth, Bootstrap, `.lmo` i18n, Theme (`luci.main.accent`), UCI Pending, App RPC
//! - Streaming single-use Download Tickets, Streaming Upload, CGI Exec, Backup Inspect
//! - Authenticated WebSocket proxy (`/ws/app/{app_id}`)

use crate::assets::{
    discover_status_cards, render_nav_stub, render_sandbox_html, render_unknown_page,
    serve_embedded_asset, serve_file_below, serve_luci_static, StaticCache, SHELL_DOCUMENT,
};
use crate::broker_client::{on_behalf_of, BrokerClient};
use crate::budget::{BodyBudget, BodyBudgetConfig};
use crate::config::GatewayConfig;
use crate::gate::{
    csrf_of, login_body, note_session, session_body, session_read, session_stream, Gate,
    SessionProofs,
};
use crate::js_wrap::{ModuleWrapper, WrapError};
use crate::plugin_ws;
use crate::search::SearchIndex;
use crate::security::{
    build_clear_cookie, build_session_cookie, extract_request_host, extract_session_cookie,
    is_valid_app_id, own_sources, parse_host_port, sandbox_csp_for_request, shell_csp_for_host,
    sibling_origins, validate_host_header, validate_same_origin, DownloadTicketStore,
    RequestScheme, PLUGIN_PAGE_CSP,
};
use crate::shared_answer::SharedAnswer;
use crate::shared_buf::{FileStamp, SharedBuffers};
use crate::slots::ClientSlots;
use crate::stored_language::{Stored, StoredLanguage};
use crate::tls::CertMeta;
use crate::ws_proxy::{ws_app_handler, WS_SESSIONS};
use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Multipart, Path, Query, Request, State};
use axum::http::{header, Extensions, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use bytes::Bytes;
use futures_util::stream;
use luci_rs_broker::protocol::{BrokerRequest, BrokerResponse, Connection, PluginWsSession};
use luci_rs_lmo::negotiate::{catalog_code, choose_language, language_setting};
use luci_rs_lmo::{discover_languages, Catalog};
use luci_rs_plugin_sdk::{PluginKind, PluginRegistry, SocketPluginRequest, SocketPluginResponse};
use luci_rs_policy::firewall::DASHBOARD_APP_ID;
use luci_rs_policy::{AclSet, MenuIndex};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::Mutex;

const DOWNLOAD_CHUNK_BYTES: usize = 128 * 1024;
/// Translation catalogs kept in memory at once. Only installed languages are
/// ever loaded, so this bounds memory on installs with many language packs.
pub const MAX_CACHED_CATALOGS: usize = 8;
/// Upper bound for the serialised catalogs kept in memory. With every LuCI
/// package installed, one language takes about 1.3 MB.
const MAX_CACHED_I18N_BYTES: usize = 8 * 1024 * 1024;
const UPLOAD_CHUNK_BYTES: usize = 128 * 1024;
const MAX_UPLOAD_BODY_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug)]
pub struct AppState<B: BrokerClient> {
    pub config: GatewayConfig,
    pub broker: B,
    pub menu: RwLock<MenuIndex>,
    pub search: RwLock<SearchIndex>,
    pub plugins: RwLock<PluginRegistry>,
    pub languages: RwLock<Vec<String>>,
    language_look: RwLock<LanguageLook>,
    stored_language: StoredLanguage,
    broker_alive: SharedAnswer<bool>,
    pub catalogs: RwLock<HashMap<String, Arc<Catalog>>>,
    /// The `/api/i18n/<lang>` answers, serialised once and shared by all
    /// requests.
    pub i18n_json: SharedBuffers<String>,
    pub js_wrapper: ModuleWrapper,
    pub static_cache: StaticCache,
    /// Places for proxied WebSocket sessions.
    pub ws_slots: Arc<ClientSlots>,
    /// Sessions the broker has confirmed lately. The handlers that log in,
    /// log out or show the session keep it up to date.
    pub proofs: SessionProofs,
    pub tickets: Mutex<DownloadTicketStore>,
    pub cert_meta: RwLock<Option<CertMeta>>,
}

impl<B: BrokerClient> AppState<B> {
    pub fn new(config: GatewayConfig, broker: B, cert_meta: Option<CertMeta>) -> Self {
        let (acls, _acl_errs) = AclSet::load_dir(&config.acl_dir);
        let (mut menu, _errs) = MenuIndex::load_dir(&config.menu_dir);
        menu.register_builtin_native_modules(&acls);
        let (plugins, _p_errs) = PluginRegistry::load_with_roots(&config.plugin_roots());
        plugins.apply_to_menu(&mut menu);
        let look = LanguageLook::now(&config);
        let languages = discover_languages(&config.lmo_dir);
        let search = SearchIndex::build(&menu, &config.www_root);
        let js_wrapper = ModuleWrapper::new(&config.www_root);
        Self {
            config,
            broker,
            menu: RwLock::new(menu),
            search: RwLock::new(search),
            plugins: RwLock::new(plugins),
            languages: RwLock::new(languages),
            language_look: RwLock::new(look),
            stored_language: StoredLanguage::default(),
            broker_alive: SharedAnswer::default(),
            catalogs: RwLock::new(HashMap::new()),
            i18n_json: SharedBuffers::new(MAX_CACHED_CATALOGS, MAX_CACHED_I18N_BYTES),
            js_wrapper,
            static_cache: StaticCache::default(),
            ws_slots: ClientSlots::new(WS_SESSIONS),
            proofs: SessionProofs::default(),
            tickets: Mutex::new(DownloadTicketStore::default()),
            cert_meta: RwLock::new(cert_meta),
        }
    }

    /// Hot-reloads `menu.d`, native plugin manifests, and `.lmo` catalogs.
    pub fn reload_metadata(&self, next_cert_meta: Option<CertMeta>) {
        let (acls, _acl_errs) = AclSet::load_dir(&self.config.acl_dir);
        let (mut menu, _errs) = MenuIndex::load_dir(&self.config.menu_dir);
        menu.register_builtin_native_modules(&acls);
        let (plugins, _p_errs) = PluginRegistry::load_with_roots(&self.config.plugin_roots());
        plugins.apply_to_menu(&mut menu);
        let search = SearchIndex::build(&menu, &self.config.www_root);
        *self.menu.write().unwrap_or_else(|e| e.into_inner()) = menu;
        *self.search.write().unwrap_or_else(|e| e.into_inner()) = search;
        *self.plugins.write().unwrap_or_else(|e| e.into_inner()) = plugins;
        self.reload_languages();
        if let Some(meta) = next_cert_meta {
            *self.cert_meta.write().unwrap_or_else(|e| e.into_inner()) = Some(meta);
        }
    }

    /// Notices language packages that were installed or removed. A look that is
    /// younger than `fresh` will do.
    fn refresh_languages(&self, fresh: Duration) {
        let seen = *self.language_look.read().unwrap_or_else(|e| e.into_inner());
        if seen.at.elapsed() < fresh {
            return;
        }
        let now = LanguageLook::now(&self.config);
        if now.stamps != seen.stamps || !seen.settled {
            self.reload_languages();
            return;
        }
        *self
            .language_look
            .write()
            .unwrap_or_else(|e| e.into_inner()) = now;
    }

    fn reload_languages(&self) {
        let mut look = self
            .language_look
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *look = LanguageLook::now(&self.config);
        *self.languages.write().unwrap_or_else(|e| e.into_inner()) =
            discover_languages(&self.config.lmo_dir);
        self.catalogs
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.i18n_json.clear();
    }

    /// `true` for a language whose catalog files exist in the catalog
    /// directory (as found at start-up or at the last reload).
    pub fn is_installed_language(&self, lang: &str) -> bool {
        let canonical = catalog_code(lang);
        self.languages
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|l| l == &canonical)
    }

    /// Returns the catalog of an installed language, from the cache when
    /// possible. For any other code (and for `en`) the result is an empty
    /// catalog that is not cached: request input never grows the cache.
    fn load_catalog(&self, lang: &str) -> Arc<Catalog> {
        if lang == "en" || !self.is_installed_language(lang) {
            return Arc::new(Catalog::new(lang));
        }
        if let Some(hit) = self
            .catalogs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(lang)
            .cloned()
        {
            return hit;
        }
        let mut catalog =
            Catalog::load_dir(&self.config.lmo_dir, lang).unwrap_or_else(|_| Catalog::new(lang));
        catalog.add_fallback(&self.shell_catalog(lang));
        let cat = Arc::new(catalog);
        let mut cache = self.catalogs.write().unwrap_or_else(|e| e.into_inner());
        while cache.len() >= MAX_CACHED_CATALOGS {
            let Some(victim) = cache.keys().next().cloned() else {
                break;
            };
            cache.remove(&victim);
        }
        cache.insert(lang.to_owned(), Arc::clone(&cat));
        cat
    }

    /// The body of `GET /api/i18n/<lang>` for an installed language (or
    /// `en`). It is built once per language; later requests share the buffer,
    /// so requests in flight do not multiply the memory a catalog takes.
    ///
    /// `shell_only` leaves the texts of the LuCI pages out, which are most of
    /// it. The log-in page is not translated when the answer takes too long.
    fn i18n_response_body(&self, lang: &str, shell_only: bool) -> Bytes {
        let key = format!("{lang}{}", if shell_only { "/shell" } else { "" });
        if let Some(hit) = self.i18n_json.get(&key, FileStamp::default()) {
            return hit;
        }
        let mut map = self.load_catalog(lang).to_client_map();
        if shell_only {
            let mut own = Catalog::new(lang);
            own.add_fallback(&self.shell_catalog(lang));
            let own = own.to_client_map();
            // A language that luci-rs has no texts for: LuCI knows some.
            if !own.is_empty() {
                map.retain(|id, _| own.contains_key(id));
            }
        }
        let body = json!({"ok": true, "lang": lang, "entries": map}).to_string();
        // `en` and languages that are not installed give a tiny document that
        // is not worth a cache entry; request input never grows the cache.
        if lang == "en" || !self.is_installed_language(lang) {
            return Bytes::from(body);
        }
        self.i18n_json
            .insert(key, FileStamp::default(), body.into_bytes())
    }

    /// The file with the texts of luci-rs itself.
    fn shell_catalog(&self, lang: &str) -> std::path::PathBuf {
        let name = format!("luci-rs.{}.lmo", lang.replace('_', "-"));
        self.config.shell_lmo_dir.join(name)
    }
}

/// Builds the full `luci-rs` Axum router with Host validation middleware.
pub fn build_router<B: BrokerClient>(state: Arc<AppState<B>>) -> Router {
    build_router_with_budget(state, BodyBudgetConfig::default())
}

/// [`build_router`] with explicit limits for buffered request bodies.
pub fn build_router_with_budget<B: BrokerClient>(
    state: Arc<AppState<B>>,
    budget: BodyBudgetConfig,
) -> Router {
    let gate = Gate {
        state: Arc::clone(&state),
        budget: BodyBudget::new(budget),
    };

    // The routes are grouped by what happens before the handler runs. These
    // are open to everybody and read no body.
    let open = Router::new()
        .route("/", get(shell_index::<B>))
        .route("/favicon.ico", get(favicon_handler))
        .route("/assets/{*path}", get(embedded_asset))
        .route("/luci-static/{*path}", get(luci_static_handler::<B>))
        .route("/sandbox/luci.js", get(sandbox_luci_runtime_handler::<B>))
        .route("/sandbox/app/{app_id}", get(sandbox_app_handler::<B>))
        // Where a page lands that sends its own frame to another LuCI page.
        .route("/sandbox/app/{app_id}/{*rest}", get(nav_stub::<B>))
        .route("/cgi-bin/luci", get(nav_stub::<B>))
        .route("/cgi-bin/luci/", get(nav_stub::<B>))
        .route("/cgi-bin/luci/{*path}", get(nav_stub::<B>))
        .route("/sandbox/mod/{*path}", get(sandbox_mod_handler::<B>))
        .route("/api/health", get(api_health::<B>))
        .route("/api/ui/language", get(api_ui_language::<B>))
        .route("/api/i18n/{lang}", get(api_i18n::<B>))
        // Works without a session, and looks at the headers only.
        .route("/api/auth/logout", post(api_logout::<B>));

    // Reading needs a session as well, which each handler checks.
    let read = Router::new()
        .route("/api/auth/session", get(api_session_info::<B>))
        .route("/api/auth/sessions", get(api_list_sessions::<B>))
        .route("/api/bootstrap", get(api_bootstrap::<B>))
        .route("/api/search", get(api_search::<B>))
        .route("/api/uci/pending", get(api_uci_pending::<B>))
        .route("/api/dhcp-backend", get(api_dhcp_backend::<B>))
        .route("/api/plugins", get(api_plugins_list::<B>))
        .route(
            "/api/plugins/{plugin_id}/manifest",
            get(api_plugin_manifest::<B>),
        )
        .route("/api/download/{ticket}", get(api_download_stream::<B>))
        .route("/ws/app/{app_id}", get(ws_app_handler::<B>))
        .route("/app/{plugin_id}/", get(plugin_index::<B>))
        .route("/app/{plugin_id}/{*path}", get(plugin_file::<B>))
        .layer(middleware::from_fn(session_read));

    let login = Router::new()
        .route("/api/auth/login", post(api_login::<B>))
        .layer(middleware::from_fn_with_state(
            gate.clone(),
            login_body::<B>,
        ));

    // Every route with a JSON body belongs here: the body is read under the
    // budget, and only for a proven session.
    let json = Router::new()
        .route("/api/auth/sessions/revoke", post(api_revoke_session::<B>))
        .route("/api/auth/verify", post(api_verify_password::<B>))
        .route(
            "/api/theme",
            get(api_get_theme::<B>).post(api_set_theme::<B>),
        )
        .route(
            "/api/server/mode",
            get(api_get_server_mode::<B>).post(api_set_server_mode::<B>),
        )
        .route(
            "/api/server/tls",
            get(api_get_tls_status::<B>).post(api_apply_tls_cert::<B>),
        )
        .route("/api/server/config", post(api_set_server_config::<B>))
        .route("/api/uci/apply", post(api_uci_apply::<B>))
        .route("/api/uci/confirm", post(api_uci_confirm::<B>))
        .route("/api/uci/revert", post(api_uci_revert::<B>))
        .route("/api/confirm", post(api_confirm::<B>))
        .route("/api/app/{app_id}/rpc", post(api_app_rpc::<B>))
        .route("/api/app/{app_id}/rpc-batch", post(api_app_rpc_batch::<B>))
        .route("/api/app/{app_id}/exec", post(api_app_exec::<B>))
        .route(
            "/api/native/commands/run",
            post(api_native_command_run::<B>),
        )
        .route(
            "/api/plugins/{plugin_id}/action",
            post(api_plugin_action::<B>),
        )
        .route(
            "/api/plugins/{plugin_id}/ws-ticket",
            post(api_plugin_ws_ticket::<B>),
        )
        .route(
            "/api/app/{app_id}/download-ticket",
            post(api_download_ticket::<B>),
        )
        .route(
            "/api/app/{app_id}/inspect-backup",
            post(api_inspect_backup::<B>),
        )
        .layer(middleware::from_fn_with_state(
            gate.clone(),
            session_body::<B>,
        ));

    // The upload is streamed to the broker chunk by chunk; it has its own
    // size limit and is not buffered under the budget.
    let upload = Router::new()
        .route("/api/app/{app_id}/upload", post(api_app_upload::<B>))
        .layer(DefaultBodyLimit::max(MAX_UPLOAD_BODY_BYTES))
        .layer(middleware::from_fn_with_state(gate, session_stream::<B>));

    open.merge(read)
        .merge(login)
        .merge(json)
        .merge(upload)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            host_validation_middleware::<B>,
        ))
        .with_state(Arc::clone(&state))
        .merge(acme_router(state))
}

/// The path at which a certificate authority looks for the proof that the
/// router has the name (RFC 8555, HTTP-01).
const ACME_CHALLENGE: &str = "/.well-known/acme-challenge/{token}";

/// Answers the certificate authority. In place of uhttpd this server is the one
/// that has to: without it no certificate of the `webroot` kind, the default of
/// OpenWrt's `acme`, could be renewed.
async fn acme_challenge<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(token): Path<String>,
) -> Response {
    let is_token = !token.is_empty()
        && token.len() <= 128
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if !is_token {
        return StatusCode::NOT_FOUND.into_response();
    }
    let reply = match state
        .broker
        .send(BrokerRequest::AcmeChallenge { token })
        .await
    {
        Ok(reply) => reply,
        Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
    };
    let answer = reply.result.as_ref().and_then(|r| r.get("answer"));
    match answer.and_then(Value::as_str) {
        Some(answer) if reply.ok => (
            [
                (header::CONTENT_TYPE, "application/octet-stream"),
                (header::CACHE_CONTROL, "no-store"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            answer.to_owned(),
        )
            .into_response(),
        _ if reply.status == 503 => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

/// The authority asks under the name in the certificate, which need not be one
/// that the operator has allowed for the interface.
fn acme_router<B: BrokerClient>(state: Arc<AppState<B>>) -> Router {
    Router::new()
        .route(ACME_CHALLENGE, get(acme_challenge::<B>))
        .layer(middleware::from_fn(|req: Request, next: Next| async move {
            on_behalf_of(peer_ip_from_ext(req.extensions()), next.run(req)).await
        }))
        .with_state(state)
}

/// What answers on port 80 while everything else is on HTTPS: the challenge of
/// a certificate authority, and redirects.
pub fn build_plain_http_router<B: BrokerClient>(
    state: Arc<AppState<B>>,
    https_port: u16,
) -> Router {
    let redirect = build_redirect_router(https_port, state.config.allowed_hosts.clone());
    acme_router(state).merge(redirect)
}

/// Builds a hardened HTTP `:80` -> HTTPS redirector that validates `Host` BEFORE
/// emitting a redirect (blocking open-redirect and host-header injection).
pub fn build_redirect_router(https_port: u16, allowed_hosts: Vec<String>) -> Router {
    let allowed = Arc::new(allowed_hosts);
    Router::new().fallback(move |headers: HeaderMap, req: Request| {
        let allowed = Arc::clone(&allowed);
        async move {
            let Some(raw_host) = extract_request_host(&headers, req.uri()) else {
                return (StatusCode::BAD_REQUEST, "missing Host header").into_response();
            };
            let Some(host) = validate_host_header(raw_host, &allowed) else {
                return (StatusCode::BAD_REQUEST, "invalid Host header").into_response();
            };
            let path_and_query = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str())
                .unwrap_or("/");
            // Ensure redirect target path always begins with single `/` (never `//evil.com`).
            let safe_path = if path_and_query.starts_with('/') && !path_and_query.starts_with("//")
            {
                path_and_query
            } else {
                "/"
            };
            let location = if https_port == 443 {
                format!("https://{host}{safe_path}")
            } else {
                format!("https://{host}:{https_port}{safe_path}")
            };
            let Ok(loc_val) = HeaderValue::from_str(&location) else {
                return (StatusCode::BAD_REQUEST, "invalid redirect URI").into_response();
            };
            let mut resp = StatusCode::PERMANENT_REDIRECT.into_response();
            resp.headers_mut().insert(header::LOCATION, loc_val);
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
    })
}

async fn host_validation_middleware<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    req: Request,
    next: Next,
) -> Response {
    let host_ok = extract_request_host(req.headers(), req.uri())
        .and_then(|h| validate_host_header(h, &state.config.allowed_hosts))
        .is_some();
    if !host_ok {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": "invalid or disallowed Host header"})),
        )
            .into_response();
    }
    note_session(&state.proofs, &req);
    let client = peer_ip_from_ext(req.extensions());
    let mut resp = on_behalf_of(client, next.run(req)).await;
    let h = resp.headers_mut();
    h.entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    h.entry(header::REFERRER_POLICY)
        .or_insert_with(|| HeaderValue::from_static("no-referrer"));
    resp
}

pub(crate) fn broker_json_response(resp: BrokerResponse) -> Response {
    let code = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut r = (code, Json(resp)).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

pub(crate) fn api_error(status: StatusCode, msg: impl Into<String>) -> Response {
    let mut r = (status, Json(json!({"ok": false, "error": msg.into()}))).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

pub(crate) fn extract_csrf(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .map(str::to_owned)
}

/// The peer of a request, for limits per client. Every listener notes it;
/// requests without one count as one client.
pub(crate) fn peer_ip_from_ext(ext: &Extensions) -> IpAddr {
    ext.get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED), |ci| ci.0.ip())
}

fn client_ip_from_ext(ext: &Extensions) -> String {
    ext.get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_owned())
}

// ---------------------------------------------------------------------------
// Shell, Assets, and Sandbox routes
// ---------------------------------------------------------------------------

async fn shell_index<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    uri: Uri,
    headers: HeaderMap,
    scheme: RequestScheme,
) -> Response {
    // The interface never runs inside a frame. A page whose frame went to the
    // start page (LuCI does that after a restart) gets the stub, which asks
    // the shell to open it.
    if headers
        .get("sec-fetch-dest")
        .is_some_and(|v| v.as_bytes() == b"iframe")
    {
        return nav_stub(State(state), uri, headers, scheme).await;
    }
    let host = extract_request_host(&headers, &uri)
        .and_then(|raw| validate_host_header(raw, &state.config.allowed_hosts));
    let mut resp = (StatusCode::OK, SHELL_DOCUMENT.as_str()).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    if let Ok(csp) = HeaderValue::from_str(&shell_csp_for_host(host.as_deref())) {
        h.insert(header::CONTENT_SECURITY_POLICY, csp);
    }
    resp
}

async fn favicon_handler() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

async fn embedded_asset(Path(path): Path<String>) -> Response {
    serve_embedded_asset(&path)
}

/// The stub is shown in the frame of a page, which gives it an opaque origin:
/// see [`sandbox_csp_for_request`] for what WebKit makes of `'self'` there.
async fn nav_stub<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    uri: Uri,
    headers: HeaderMap,
    scheme: RequestScheme,
) -> Response {
    let mut stub = render_nav_stub();
    let own = extract_request_host(&headers, &uri)
        .and_then(|raw| parse_host_port(raw, &state.config.allowed_hosts))
        .map(|(host, port)| own_sources(&host, port, scheme));
    let policy = stub.headers().get(header::CONTENT_SECURITY_POLICY);
    let policy = policy.and_then(|csp| csp.to_str().ok());
    let policy = policy.zip(own).and_then(|(csp, own)| {
        HeaderValue::from_str(&csp.replace("script-src 'self'", &format!("script-src {own}"))).ok()
    });
    if let Some(policy) = policy {
        stub.headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, policy);
    }
    stub
}

async fn sandbox_luci_runtime_handler<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
) -> Response {
    match state.js_wrapper.load_luci_runtime() {
        Ok(js) => (
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    "application/javascript; charset=utf-8",
                ),
                (header::CACHE_CONTROL, "public, max-age=60"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            js,
        )
            .into_response(),
        Err(WrapError::NotFound) => api_error(StatusCode::NOT_FOUND, "luci.js not found"),
        Err(WrapError::InvalidPath) => api_error(StatusCode::BAD_REQUEST, "invalid runtime path"),
        Err(WrapError::TooLarge) => api_error(StatusCode::PAYLOAD_TOO_LARGE, "runtime too large"),
        Err(WrapError::Io(e)) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

async fn luci_static_handler<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(path): Path<String>,
    ext: Extensions,
) -> Response {
    let client = peer_ip_from_ext(&ext);
    serve_luci_static(&state.static_cache, client, &state.config.www_root, &path)
}

/// Bounds for what the page document repeats from its address. The routes and
/// views of LuCI are far below them; the nonce of the shell has 64 characters.
const MAX_PAGE_ROUTE_BYTES: usize = 1024;
const MAX_PAGE_VIEW_BYTES: usize = 256;
const MAX_PAGE_NONCE_BYTES: usize = 128;

/// What the shell mounts for its Dashboard (`openOverview()` in `shell.js`):
/// LuCI's own overview view, which stock LuCI reaches through a template.
const DASHBOARD_ROUTE: &str = "admin/status/overview";
const DASHBOARD_VIEW: &str = "status/index";

#[derive(Debug, Deserialize)]
struct SandboxQuery {
    #[serde(default)]
    route: String,
    #[serde(default)]
    view: String,
    #[serde(default)]
    nonce: String,
}

fn parse_upstream_port(url: &str) -> Option<u16> {
    let after_scheme = url
        .strip_prefix("ws://")
        .or_else(|| url.strip_prefix("wss://"))
        .or_else(|| url.strip_prefix("http://"))
        .or_else(|| url.strip_prefix("https://"))?;
    let authority = after_scheme.split('/').next()?;
    let port_str = if let Some((_, rest)) = authority.rsplit_once("]:") {
        rest
    } else {
        authority.rsplit_once(':')?.1
    };
    port_str.parse::<u16>().ok().filter(|&p| p > 0)
}

async fn sandbox_app_handler<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(app_id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    Query(q): Query<SandboxQuery>,
) -> Response {
    // Every page the shell mounts has these three. Without them the address is
    // one a page sent its own frame to ("collectd", "?x=y").
    if q.nonce.is_empty() && q.view.is_empty() && q.route.is_empty() {
        return nav_stub(State(state), uri, headers, scheme).await;
    }
    if !is_valid_app_id(&app_id) {
        return api_error(StatusCode::BAD_REQUEST, "invalid app_id");
    }
    // The address needs no session, and each answer holds a copy of these.
    if q.route.len() > MAX_PAGE_ROUTE_BYTES
        || q.view.len() > MAX_PAGE_VIEW_BYTES
        || q.nonce.len() > MAX_PAGE_NONCE_BYTES
    {
        return api_error(StatusCode::BAD_REQUEST, "page address is too long");
    }
    // The policy below follows from the app alone, so the app must be the one
    // the view belongs to: otherwise a page could have its own code run under
    // the wider policy of another app.
    let known =
        (app_id == DASHBOARD_APP_ID && q.route == DASHBOARD_ROUTE && q.view == DASHBOARD_VIEW)
            || state
                .menu
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .is_app_view(&app_id, &q.route, &q.view);
    if !known {
        return render_unknown_page();
    }
    let has_luci_base = state
        .config
        .www_root
        .join("luci-static")
        .join("resources")
        .join("luci.js")
        .is_file();
    let has_upgrades_card = state
        .config
        .www_root
        .join("luci-static")
        .join("resources")
        .join("view")
        .join("status")
        .join("include")
        .join("11_upgrades.js")
        .is_file();
    let (req_host, req_port) = extract_request_host(&headers, &uri)
        .and_then(|raw| parse_host_port(raw, &state.config.allowed_hosts))
        .unzip();
    let ttyd_port = parse_upstream_port(&state.config.ttyd_upstream).or(Some(7681));
    let html = render_sandbox_html(&app_id, &q.route, &q.view, &q.nonce, has_luci_base);
    let mut resp = (StatusCode::OK, html).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("SAMEORIGIN"),
    );
    let csp_str = sandbox_csp_for_request(
        &app_id,
        req_host.as_deref(),
        req_port.flatten(),
        scheme,
        ttyd_port,
        has_upgrades_card,
    );
    if let Ok(csp) = HeaderValue::from_str(&csp_str) {
        h.insert(header::CONTENT_SECURITY_POLICY, csp);
    }
    resp
}

async fn sandbox_mod_handler<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(path): Path<String>,
) -> Response {
    match state.js_wrapper.load_wrapped(&path) {
        Ok(js) => (
            StatusCode::OK,
            [
                (
                    header::CONTENT_TYPE,
                    "application/javascript; charset=utf-8",
                ),
                (header::CACHE_CONTROL, "public, max-age=60"),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            ],
            js,
        )
            .into_response(),
        Err(WrapError::InvalidPath) => api_error(StatusCode::BAD_REQUEST, "invalid module path"),
        Err(WrapError::NotFound) => api_error(StatusCode::NOT_FOUND, "module not found"),
        Err(WrapError::TooLarge) => api_error(StatusCode::PAYLOAD_TOO_LARGE, "module too large"),
        Err(WrapError::Io(e)) => api_error(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Auth & Bootstrap API
// ---------------------------------------------------------------------------

async fn api_health<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    // The shell on the other of the two ports of this host may read the
    // answer: it waits here for the server it has just told to move. The
    // answer holds nothing a visitor of the log-in page does not get.
    let sibling = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .filter(|origin| {
            extract_request_host(&headers, &uri)
                .and_then(|raw| validate_host_header(raw, &state.config.allowed_hosts))
                .is_some_and(|host| sibling_origins(&host).iter().any(|o| o == origin))
        })
        .and_then(|origin| HeaderValue::from_str(origin).ok());
    let mut resp = api_health_body(&state).await;
    resp.headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Origin"));
    if let Some(origin) = sibling {
        resp.headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    }
    resp
}

/// How long somebody waits to hear that the broker is there.
const HEALTH_WAIT: Duration = Duration::from_secs(5);

async fn api_health_body<B: BrokerClient>(state: &Arc<AppState<B>>) -> Response {
    // Anybody may ask, so one question to the broker answers all who do. Its
    // answer is good for a second, also a bad one. After a change of the port
    // it is a new one, because the gateway is a new process then.
    let ping = || {
        let state = Arc::clone(state);
        async move {
            state
                .broker
                .send(BrokerRequest::Ping)
                .await
                .is_ok_and(|r| r.ok)
        }
    };
    let broker_ok = state.broker_alive.get(HEALTH_WAIT, ping).await == Some(true);
    let cert = state
        .cert_meta
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    (
        if broker_ok {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(json!({
            "ok": broker_ok,
            "coexist": state.config.coexist,
            "tls": cert,
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
struct LoginBody {
    username: String,
    password: String,
}

async fn api_login<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    ext: Extensions,
    Json(body): Json<LoginBody>,
) -> Response {
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, false) {
        return api_error(StatusCode::FORBIDDEN, "cross-origin login blocked");
    }
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let resp = match state
        .broker
        .send(BrokerRequest::Login {
            username: body.username,
            password: body.password,
            client_ip: client_ip_from_ext(&ext),
            user_agent: ua,
        })
        .await
    {
        Ok(r) => r,
        Err(e) => return api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    if !resp.ok {
        return broker_json_response(resp);
    }

    let Some(res) = resp.result else {
        return api_error(StatusCode::BAD_GATEWAY, "malformed broker login response");
    };
    let Some(cookie_token) = res.get("cookie").and_then(Value::as_str) else {
        return api_error(StatusCode::BAD_GATEWAY, "missing session handle");
    };
    if let Some(csrf) = csrf_of(Some(&res)) {
        state.proofs.learn(cookie_token, csrf);
    }
    state.refresh_languages(Duration::ZERO);
    let cookie_hdr = build_session_cookie(cookie_token, state.config.secure_cookies);

    // Strip raw cookie token from JSON body; browser stores it strictly in HttpOnly cookie.
    let safe_body = json!({
        "ok": true,
        "status": 200,
        "result": {
            "username": res.get("username"),
            "mgmt_id": res.get("mgmt_id"),
            "csrf": res.get("csrf"),
        }
    });
    let mut http_resp = (StatusCode::OK, Json(safe_body)).into_response();
    http_resp
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(&cookie_hdr) {
        http_resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    http_resp
}

async fn api_logout<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
) -> Response {
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, false) {
        return api_error(StatusCode::FORBIDDEN, "cross-origin logout blocked");
    }
    if let Some(cookie) = extract_session_cookie(&headers) {
        // The broker compares the token with the one of the session, so that
        // no page of another port signs the operator out.
        let Some(csrf) = extract_csrf(&headers) else {
            return api_error(StatusCode::UNAUTHORIZED, "missing CSRF token");
        };
        let answer = state
            .broker
            .send(BrokerRequest::Logout {
                cookie: cookie.clone(),
                csrf,
            })
            .await;
        // Whatever the answer is, the next request asks the broker again.
        state.proofs.forget(&cookie);
        // Without the broker's word the session may live on. The cookie stays
        // then, so that the browser can ask again.
        match answer {
            Ok(r) if r.ok => {}
            Ok(r) => return broker_json_response(r),
            Err(e) => return api_error(StatusCode::BAD_GATEWAY, e.to_string()),
        }
    }
    let mut http_resp = (StatusCode::OK, Json(json!({"ok": true}))).into_response();
    http_resp
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(&build_clear_cookie(state.config.secure_cookies)) {
        http_resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    http_resp
}

async fn api_session_info<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
) -> Response {
    let Some(cookie) = extract_session_cookie(&headers) else {
        return api_error(StatusCode::UNAUTHORIZED, "not authenticated");
    };
    match state
        .broker
        .send(BrokerRequest::SessionInfo {
            cookie: cookie.clone(),
            touch: false,
        })
        .await
    {
        Ok(r) => {
            match csrf_of(r.result.as_ref()) {
                Some(csrf) if r.ok => state.proofs.learn(&cookie, csrf),
                _ => state.proofs.forget(&cookie),
            }
            broker_json_response(r)
        }
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

async fn api_list_sessions<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
) -> Response {
    let Some(cookie) = extract_session_cookie(&headers) else {
        return api_error(StatusCode::UNAUTHORIZED, "not authenticated");
    };
    match state
        .broker
        .send(BrokerRequest::ListSessions { cookie })
        .await
    {
        Ok(r) => broker_json_response(r),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct RevokeBody {
    mgmt_id: String,
}

async fn api_revoke_session<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    Json(body): Json<RevokeBody>,
) -> Response {
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, false) {
        return api_error(StatusCode::FORBIDDEN, "cross-origin revoke blocked");
    }
    let (Some(cookie), Some(csrf)) = (extract_session_cookie(&headers), extract_csrf(&headers))
    else {
        return api_error(StatusCode::UNAUTHORIZED, "missing session or CSRF token");
    };
    match state
        .broker
        .send(BrokerRequest::RevokeSession {
            cookie,
            csrf,
            mgmt_id: body.mgmt_id,
        })
        .await
    {
        Ok(r) => broker_json_response(r),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct VerifyBody {
    password: String,
}

async fn api_verify_password<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    ext: Extensions,
    Json(body): Json<VerifyBody>,
) -> Response {
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, false) {
        return api_error(StatusCode::FORBIDDEN, "cross-origin verify blocked");
    }
    let (Some(cookie), Some(csrf)) = (extract_session_cookie(&headers), extract_csrf(&headers))
    else {
        return api_error(StatusCode::UNAUTHORIZED, "missing session or CSRF token");
    };
    match state
        .broker
        .send(BrokerRequest::VerifyPassword {
            cookie,
            csrf,
            password: body.password,
            client_ip: client_ip_from_ext(&ext),
        })
        .await
    {
        Ok(r) => broker_json_response(r),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

/// A look at the catalog directory.
#[derive(Debug, Clone, Copy)]
struct LanguageLook {
    at: Instant,
    /// Of the directories with the catalogs of LuCI and with those of luci-rs,
    /// which come in packages of their own.
    stamps: [Option<SystemTime>; 2],
    /// The next change will give the directory another stamp. Some file
    /// systems count in whole seconds, so one file of a package may come
    /// before a look and the next one after it, with the same stamp.
    settled: bool,
}

impl LanguageLook {
    fn now(config: &GatewayConfig) -> Self {
        let stamps = [&config.lmo_dir, &config.shell_lmo_dir]
            .map(|dir| std::fs::metadata(dir).and_then(|m| m.modified()).ok());
        // A stamp in the future is no reason to look again and again.
        let mut ages = stamps.iter().flatten().filter_map(|s| s.elapsed().ok());
        Self {
            at: Instant::now(),
            stamps,
            settled: ages.all(|age| age > Duration::from_secs(2)),
        }
    }
}

/// Anybody may ask for the language, so that alone looks for new ones once in
/// this time.
const LANGUAGES_FRESH: Duration = Duration::from_secs(1);
/// The log-in page does not wait longer for the language set in LuCI.
const LOGIN_LANGUAGE_WAIT: Duration = Duration::from_millis(250);
/// With a session it is worth to wait, as for the menu and the theme.
const SESSION_LANGUAGE_WAIT: Duration = Duration::from_secs(3);

struct UiLanguage {
    /// The language to use.
    lang: String,
    /// What is set in LuCI; `None` when it could not be read now.
    setting: Option<String>,
    /// The name of the device, if it is known.
    hostname: Option<String>,
    installed: Vec<String>,
}

async fn ui_language<B: BrokerClient>(
    state: &Arc<AppState<B>>,
    headers: &HeaderMap,
    wait: Duration,
) -> UiLanguage {
    let read = || {
        let state = Arc::clone(state);
        async move {
            let reply = state.broker.send(BrokerRequest::GetUiLanguage).await.ok()?;
            let result = reply.result.filter(|_| reply.ok)?;
            let text = |name| result.get(name).and_then(Value::as_str);
            Some(Stored {
                setting: language_setting(text("setting")?).to_owned(),
                hostname: text("hostname").map(str::to_owned),
            })
        }
    };
    let stored = state.stored_language.get(wait, read).await;
    state.refresh_languages(LANGUAGES_FRESH);
    let installed = state
        .languages
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let header = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("en");
    UiLanguage {
        lang: choose_language(
            stored.known.as_ref().map_or("auto", |k| &k.setting),
            header,
            &installed,
        ),
        setting: stored.now.map(|now| now.setting),
        hostname: stored.known.and_then(|known| known.hostname),
        installed,
    }
}

async fn api_ui_language<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
) -> Response {
    let ui = ui_language(&state, &headers, LOGIN_LANGUAGE_WAIT).await;
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "ok": true,
            "lang": ui.lang,
            "setting": ui.setting,
            "hostname": ui.hostname,
        })),
    )
        .into_response()
}

/// The routes that a session does not get to see. The broker evaluates the
/// menu `depends` (fs, uci, acl): `excluded` holds for every session, `denied`
/// is what the ACL groups of this one do not cover. Without this answer there
/// is no menu, else a session would see what it has no right to.
async fn hidden_routes<B: BrokerClient>(
    state: &AppState<B>,
    cookie: String,
) -> Result<HashSet<String>, Response> {
    let question = BrokerRequest::FilterMenuRoutes { cookie };
    let answer = match state.broker.send(question).await {
        Ok(r) if r.ok => r.result.unwrap_or_default(),
        Ok(r) => return Err(broker_json_response(r)),
        Err(e) => return Err(api_error(StatusCode::BAD_GATEWAY, e.to_string())),
    };
    let mut hidden = HashSet::new();
    for key in ["excluded", "denied"] {
        let Some(routes) = answer.get(key).and_then(Value::as_array) else {
            return Err(api_error(
                StatusCode::BAD_GATEWAY,
                "malformed broker menu answer",
            ));
        };
        hidden.extend(routes.iter().filter_map(Value::as_str).map(str::to_owned));
    }
    Ok(hidden)
}

/// The version as `apk` writes it. The recipe of the OpenWrt package gives the
/// release at build time; another build has none. Only for those who are logged
/// in: which version runs is nobody else's business.
fn package_version() -> String {
    let release = option_env!("LUCI_RS_PKG_RELEASE").filter(|r| !r.is_empty());
    let suffix = release.map(|r| format!("-r{r}")).unwrap_or_default();
    format!("{}{suffix}", env!("CARGO_PKG_VERSION"))
}

async fn api_bootstrap<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
) -> Response {
    let Some(cookie) = extract_session_cookie(&headers) else {
        return api_error(StatusCode::UNAUTHORIZED, "not authenticated");
    };
    let theme_resp = match state
        .broker
        .send(BrokerRequest::GetTheme {
            cookie: cookie.clone(),
        })
        .await
    {
        Ok(r) => r,
        Err(e) => return api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    // Without a theme the interface still starts, in its usual colours.
    if !theme_resp.ok && theme_resp.status != 502 {
        return broker_json_response(theme_resp);
    }

    let hidden = match hidden_routes(&state, cookie).await {
        Ok(hidden) => hidden,
        Err(resp) => return resp,
    };

    let menu_tree = state
        .menu
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .build_tree_excluding("admin", &hidden);
    // A page that is loaded after an installation has the new language.
    state.refresh_languages(Duration::ZERO);
    let ui = ui_language(&state, &headers, SESSION_LANGUAGE_WAIT).await;
    let i18n = state.load_catalog(&ui.lang).to_client_map();
    let status_cards = discover_status_cards(&state.config.www_root);

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "result": {
                "menu": menu_tree,
                "status_cards": status_cards,
                "lang": ui.lang,
                "available_languages": ui.installed,
                "language_setting": ui.setting,
                "hostname": ui.hostname,
                "version": package_version(),
                "i18n": i18n,
                "theme": theme_resp.result,
                "server": {
                    "coexist": state.config.coexist,
                    "https_port": live_https_port(&state.config),
                    "http_port": live_http_port(&state.config),
                },
            }
        })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

#[derive(Debug, Deserialize)]
struct SearchQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    lang: String,
    #[serde(default)]
    limit: Option<usize>,
}

async fn api_search<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    Query(sq): Query<SearchQuery>,
) -> Response {
    let Some(cookie) = extract_session_cookie(&headers) else {
        return api_error(StatusCode::UNAUTHORIZED, "not authenticated");
    };
    // Restricted accounts never see ACL-denied admin routes or setting titles
    // in search results. What the session was shown at the last page load does
    // not count: a page that has become available since was not found.
    let hidden = match hidden_routes(&state, cookie).await {
        Ok(hidden) => hidden,
        Err(resp) => return resp,
    };

    let catalog = if !sq.lang.is_empty()
        && sq.lang != "en"
        && sq.lang.len() <= 16
        && sq
            .lang
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Some(state.load_catalog(&catalog_code(&sq.lang)))
    } else {
        None
    };

    let limit = sq.limit.unwrap_or(14).clamp(1, 30);
    let (total_docs, hits) = {
        let idx = state.search.read().unwrap_or_else(|e| e.into_inner());
        (
            idx.doc_count(),
            idx.query(&sq.q, catalog.as_deref(), &hidden, limit),
        )
    };

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "result": {
                "query": sq.q,
                "total_docs": total_docs,
                "hits": hits,
            }
        })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

#[derive(Debug, Deserialize)]
struct I18nQuery {
    /// `shell`: only the texts of luci-rs itself.
    #[serde(default)]
    part: String,
}

async fn api_i18n<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(lang): Path<String>,
    Query(query): Query<I18nQuery>,
) -> Response {
    if lang.is_empty()
        || lang.len() > 16
        || !lang
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return api_error(StatusCode::BAD_REQUEST, "invalid language code");
    }
    // One spelling, so that a language is not in the caches more than once.
    let clean = catalog_code(&lang);
    if clean != "en" && !state.is_installed_language(&clean) {
        return api_error(StatusCode::NOT_FOUND, "language is not installed");
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        state.i18n_response_body(&clean, query.part == "shell"),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Theme (`luci.main.accent`) & Pending UCI API
// ---------------------------------------------------------------------------

async fn api_get_theme<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
) -> Response {
    let Some(cookie) = extract_session_cookie(&headers) else {
        return api_error(StatusCode::UNAUTHORIZED, "not authenticated");
    };
    match state.broker.send(BrokerRequest::GetTheme { cookie }).await {
        Ok(r) => broker_json_response(r),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

/// The ports of this process, whatever is set for the next start. A listener
/// that is off counts with the usual port of the mode.
fn live_https_port(config: &GatewayConfig) -> u16 {
    let usual = if config.coexist { 8443 } else { 443 };
    config.listen_https.map_or(usual, |a| a.port())
}

fn live_http_port(config: &GatewayConfig) -> u16 {
    config.listen_http.map_or(80, |a| a.port())
}

async fn api_get_server_mode<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
) -> Response {
    let Some(cookie) = extract_session_cookie(&headers) else {
        return api_error(StatusCode::UNAUTHORIZED, "not authenticated");
    };
    let config = &state.config;
    match state
        .broker
        .send(BrokerRequest::GetServerMode { cookie })
        .await
    {
        Ok(mut r) => {
            if r.ok {
                if let Some(obj) = r.result.as_mut().and_then(Value::as_object_mut) {
                    obj.insert("live_coexist".into(), json!(config.coexist));
                    obj.insert("live_https_port".into(), json!(live_https_port(config)));
                    obj.insert("live_http_port".into(), json!(live_http_port(config)));
                }
            }
            broker_json_response(r)
        }
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct SetServerModeBody {
    replace_luci: bool,
    #[serde(default)]
    https_port: Option<u16>,
    #[serde(default)]
    http_port: Option<u16>,
    #[serde(default)]
    redirect_https: Option<bool>,
    /// Broker-issued confirmation that the Trusted Shell approved through
    /// `POST /api/confirm` for exactly this request.
    #[serde(default)]
    confirm_id: Option<String>,
}

async fn api_set_server_mode<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    Json(body): Json<SetServerModeBody>,
) -> Response {
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, true) {
        return api_error(StatusCode::FORBIDDEN, "cross-origin request blocked");
    }
    let (Some(cookie), Some(csrf)) = (extract_session_cookie(&headers), extract_csrf(&headers))
    else {
        return api_error(StatusCode::UNAUTHORIZED, "missing session or CSRF token");
    };
    match state
        .broker
        .send(BrokerRequest::SetServerMode {
            cookie,
            csrf,
            replace_luci: body.replace_luci,
            https_port: body.https_port,
            http_port: body.http_port,
            redirect_https: body.redirect_https,
            confirm_id: body.confirm_id,
        })
        .await
    {
        Ok(r) => broker_json_response(r),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct SetThemeBody {
    mode: String,
    surface: String,
    accent: String,
    #[serde(default)]
    ha_role_accent: bool,
    #[serde(default)]
    menu: Option<String>,
}

async fn api_set_theme<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    Json(body): Json<SetThemeBody>,
) -> Response {
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, false) {
        return api_error(StatusCode::FORBIDDEN, "cross-origin theme update blocked");
    }
    let (Some(cookie), Some(csrf)) = (extract_session_cookie(&headers), extract_csrf(&headers))
    else {
        return api_error(StatusCode::UNAUTHORIZED, "missing session or CSRF token");
    };
    match state
        .broker
        .send(BrokerRequest::SetTheme {
            cookie,
            csrf,
            mode: body.mode,
            surface: body.surface,
            accent: body.accent,
            ha_role_accent: body.ha_role_accent,
            menu: body.menu,
        })
        .await
    {
        Ok(r) => broker_json_response(r),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

async fn api_get_tls_status<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
) -> Response {
    let Some(cookie) = extract_session_cookie(&headers) else {
        return api_error(StatusCode::UNAUTHORIZED, "not authenticated");
    };
    let mut resp = match state
        .broker
        .send(BrokerRequest::GetTlsStatus { cookie })
        .await
    {
        Ok(r) => r,
        Err(e) => return api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    if resp.ok {
        let cert_meta = state
            .cert_meta
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let (Some(Value::Object(ref mut obj)), Some(meta)) = (&mut resp.result, cert_meta) {
            obj.insert("fingerprint".into(), Value::String(meta.sha256_fingerprint));
            obj.insert("cert_count".into(), Value::from(meta.cert_count));
            obj.insert("loaded_at_unix".into(), Value::from(meta.loaded_at_unix));
            obj.insert(
                "ephemeral_self_signed".into(),
                Value::Bool(meta.self_signed),
            );
        }
    }
    broker_json_response(resp)
}

#[derive(Debug, Deserialize)]
struct ApplyTlsBody {
    source: String,
    #[serde(default)]
    acme_domain: Option<String>,
    #[serde(default)]
    confirm_id: Option<String>,
}

async fn api_apply_tls_cert<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    Json(body): Json<ApplyTlsBody>,
) -> Response {
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, true) {
        return api_error(StatusCode::FORBIDDEN, "cross-origin TLS update blocked");
    }
    let (Some(cookie), Some(csrf)) = (extract_session_cookie(&headers), extract_csrf(&headers))
    else {
        return api_error(StatusCode::UNAUTHORIZED, "missing session or CSRF token");
    };
    match state
        .broker
        .send(BrokerRequest::ApplyTlsCert {
            cookie,
            csrf,
            source: body.source,
            acme_domain: body.acme_domain,
            confirm_id: body.confirm_id,
        })
        .await
    {
        Ok(r) => broker_json_response(r),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct SetServerConfigBody {
    listen_addr: String,
    policy_mode: String,
    #[serde(default)]
    allowed_hosts: Vec<String>,
    ttyd_upstream: String,
    #[serde(default)]
    confirm_id: Option<String>,
}

async fn api_set_server_config<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    Json(body): Json<SetServerConfigBody>,
) -> Response {
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, true) {
        return api_error(
            StatusCode::FORBIDDEN,
            "cross-origin server config update blocked",
        );
    }
    let (Some(cookie), Some(csrf)) = (extract_session_cookie(&headers), extract_csrf(&headers))
    else {
        return api_error(StatusCode::UNAUTHORIZED, "missing session or CSRF token");
    };
    // The gateway restarts with the new list and then refuses every request
    // whose Host is not in it. The name this very request came in under must
    // stay allowed, or the operator is locked out of the web interface.
    let new_hosts: Vec<String> = body
        .allowed_hosts
        .iter()
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .collect();
    if !new_hosts.is_empty() {
        let current = extract_request_host(&headers, &uri)
            .and_then(|raw| validate_host_header(raw, &state.config.allowed_hosts));
        let Some(current) = current else {
            return api_error(StatusCode::BAD_REQUEST, "invalid or disallowed Host header");
        };
        if validate_host_header(&current, &new_hosts).is_none() {
            return api_error(
                StatusCode::BAD_REQUEST,
                format!(
                    "allowed_hosts must contain {current}, the name you are using now; \
                     without it the web interface would refuse your next request"
                ),
            );
        }
    }
    match state
        .broker
        .send(BrokerRequest::SetServerConfig {
            cookie,
            csrf,
            listen_addr: body.listen_addr,
            policy_mode: body.policy_mode,
            allowed_hosts: body.allowed_hosts,
            ttyd_upstream: body.ttyd_upstream,
            confirm_id: body.confirm_id,
        })
        .await
    {
        Ok(r) => broker_json_response(r),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

async fn api_uci_pending<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
) -> Response {
    let Some(cookie) = extract_session_cookie(&headers) else {
        return api_error(StatusCode::UNAUTHORIZED, "not authenticated");
    };
    match state
        .broker
        .send(BrokerRequest::UciPending { cookie })
        .await
    {
        Ok(r) => broker_json_response(r),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

/// Where Kea hands out the addresses, for the pages that set up dnsmasq and
/// odhcpd.
async fn api_dhcp_backend<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
) -> Response {
    let Some(cookie) = extract_session_cookie(&headers) else {
        return api_error(StatusCode::UNAUTHORIZED, "not authenticated");
    };
    let answer = state
        .broker
        .send(BrokerRequest::GetDhcpBackend { cookie })
        .await;
    match answer {
        Ok(BrokerResponse {
            ok: true,
            result: Some(backend),
            ..
        }) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({"ok": true, "backend": backend})),
        )
            .into_response(),
        Ok(r) => broker_json_response(r),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Debug, Default, Deserialize)]
struct UciOpBody {
    /// App on whose behalf the Trusted Shell acts; the shell's own identity
    /// when the operator used the pending-changes drawer.
    #[serde(default)]
    app_id: Option<String>,
    #[serde(default)]
    rollback: Option<bool>,
    #[serde(default)]
    apply_id: Option<String>,
}

const SHELL_APP_ID: &str = "luci-rs-shell";

/// Common checks of the `/api/uci/{apply,confirm,revert}` endpoints.
fn uci_op_prelude<B: BrokerClient>(
    state: &AppState<B>,
    headers: &HeaderMap,
    uri: &Uri,
    scheme: RequestScheme,
    body: &UciOpBody,
) -> Result<(String, String, String), Response> {
    if !validate_same_origin(headers, uri, scheme, &state.config.allowed_hosts, true) {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "cross-origin request blocked",
        ));
    }
    let (Some(cookie), Some(csrf)) = (extract_session_cookie(headers), extract_csrf(headers))
    else {
        return Err(api_error(
            StatusCode::UNAUTHORIZED,
            "missing session or CSRF token",
        ));
    };
    let app_id = body.app_id.as_deref().unwrap_or(SHELL_APP_ID).to_owned();
    if !is_valid_app_id(&app_id) {
        return Err(api_error(StatusCode::BAD_REQUEST, "invalid app id"));
    }
    Ok((cookie, csrf, app_id))
}

async fn uci_op_send<B: BrokerClient>(state: &AppState<B>, req: BrokerRequest) -> Response {
    match state.broker.send(req).await {
        Ok(r) => broker_json_response(r),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

/// Applies the staged UCI changes; by default with rpcd's rollback, which
/// the caller cancels through `/api/uci/confirm`.
async fn api_uci_apply<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    Json(body): Json<UciOpBody>,
) -> Response {
    let (cookie, csrf, app_id) = match uci_op_prelude(&state, &headers, &uri, scheme, &body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    uci_op_send(
        &state,
        BrokerRequest::UciApply {
            cookie,
            csrf,
            app_id,
            rollback: body.rollback.unwrap_or(true),
            apply_id: body.apply_id,
        },
    )
    .await
}

async fn api_uci_confirm<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    Json(body): Json<UciOpBody>,
) -> Response {
    let (cookie, csrf, _) = match uci_op_prelude(&state, &headers, &uri, scheme, &body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let apply_id = body.apply_id;
    let confirm = BrokerRequest::UciConfirm {
        cookie,
        csrf,
        apply_id,
    };
    uci_op_send(&state, confirm).await
}

async fn api_uci_revert<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    Json(body): Json<UciOpBody>,
) -> Response {
    let (cookie, csrf, app_id) = match uci_op_prelude(&state, &headers, &uri, scheme, &body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    uci_op_send(
        &state,
        BrokerRequest::UciRevert {
            cookie,
            csrf,
            app_id,
        },
    )
    .await
}

// ---------------------------------------------------------------------------
// Per-App RPC, CGI-Exec, Single-use Download Ticket, Streaming Upload, Backup
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct AppRpcBody {
    object: String,
    method: String,
    #[serde(default)]
    params: Map<String, Value>,
    /// Broker-issued confirmation that the Trusted Shell approved through
    /// `POST /api/confirm` for exactly this request.
    #[serde(default)]
    confirm_id: Option<String>,
}

async fn api_app_rpc<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(app_id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    Json(body): Json<AppRpcBody>,
) -> Response {
    if !is_valid_app_id(&app_id) {
        return api_error(StatusCode::BAD_REQUEST, "invalid app_id");
    }
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, false) {
        return api_error(StatusCode::FORBIDDEN, "cross-origin RPC blocked");
    }
    let (Some(cookie), Some(csrf)) = (extract_session_cookie(&headers), extract_csrf(&headers))
    else {
        return api_error(StatusCode::UNAUTHORIZED, "missing session or CSRF token");
    };
    match state
        .broker
        .send(BrokerRequest::AppRpc {
            cookie,
            csrf,
            app_id,
            object: body.object,
            method: body.method,
            params: body.params,
            confirm_id: body.confirm_id,
        })
        .await
    {
        Ok(r) => broker_json_response(r),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct ConfirmBody {
    confirm_id: String,
    /// What the page of a plugin has asked the approval for, as the operator
    /// was shown it. The broker compares.
    #[serde(default)]
    plugin_ws: Option<PluginWsSession>,
}

/// Approves a pending broker-held confirmation of the caller's session.
///
/// Called only by the Trusted Shell after the operator pressed "confirm" in
/// the shell's own dialog. The sandbox bridge has no message that leads here,
/// and a sandboxed frame cannot call it directly: it has an opaque origin
/// (the `Origin: null` it sends is rejected below), no session cookie and no
/// CSRF token.
async fn api_confirm<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    Json(body): Json<ConfirmBody>,
) -> Response {
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, true) {
        return api_error(StatusCode::FORBIDDEN, "cross-origin request blocked");
    }
    let (Some(cookie), Some(csrf)) = (extract_session_cookie(&headers), extract_csrf(&headers))
    else {
        return api_error(StatusCode::UNAUTHORIZED, "missing session or CSRF token");
    };
    let id = body.confirm_id.trim();
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return api_error(StatusCode::BAD_REQUEST, "invalid confirm_id");
    }
    match state
        .broker
        .send(BrokerRequest::ApproveConfirm {
            cookie,
            csrf,
            confirm_id: id.to_owned(),
            plugin_ws: body.plugin_ws,
        })
        .await
    {
        Ok(r) if r.ok => {
            let mut resp = Json(json!({"ok": true})).into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Ok(r) => broker_json_response(r),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

const MAX_RPC_BATCH_SIZE: usize = 64;

/// Time for all calls of a batch together. Below the 150 s after which the
/// listener closes a connection on which nothing moves: the page then gets the
/// answers that are there instead of a network error.
const RPC_BATCH_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Deserialize)]
struct AppRpcBatchItem {
    #[serde(default)]
    id: Value,
    object: String,
    method: String,
    #[serde(default)]
    params: Map<String, Value>,
    /// Broker-issued confirmation that the Trusted Shell approved through
    /// `POST /api/confirm` for exactly this request.
    #[serde(default)]
    confirm_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AppRpcBatchBody {
    calls: Vec<AppRpcBatchItem>,
}

/// Executes a LuCI JSON-RPC batch (at most [`MAX_RPC_BATCH_SIZE`] calls) with
/// independent Capability Firewall + `rpcd` enforcement on every item in the
/// batch. The calls run one after the other; those that find no time left
/// answer 504.
async fn api_app_rpc_batch<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(app_id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    Json(body): Json<AppRpcBatchBody>,
) -> Response {
    if !is_valid_app_id(&app_id) {
        return api_error(StatusCode::BAD_REQUEST, "invalid app_id");
    }
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, false) {
        return api_error(StatusCode::FORBIDDEN, "cross-origin RPC batch blocked");
    }
    if body.calls.is_empty() || body.calls.len() > MAX_RPC_BATCH_SIZE {
        return api_error(
            StatusCode::BAD_REQUEST,
            format!("RPC batch must contain between 1 and {MAX_RPC_BATCH_SIZE} calls"),
        );
    }
    let (Some(cookie), Some(csrf)) = (extract_session_cookie(&headers), extract_csrf(&headers))
    else {
        return api_error(StatusCode::UNAUTHORIZED, "missing session or CSRF token");
    };

    let deadline = tokio::time::Instant::now() + RPC_BATCH_TIMEOUT;
    let mut results = Vec::with_capacity(body.calls.len());
    for item in body.calls {
        let resp = if tokio::time::Instant::now() >= deadline {
            BrokerResponse::err(504, "not sent: the calls before it took too long")
        } else {
            let call = state.broker.send(BrokerRequest::AppRpc {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                app_id: app_id.clone(),
                object: item.object,
                method: item.method,
                params: item.params,
                confirm_id: item.confirm_id,
            });
            match tokio::time::timeout_at(deadline, call).await {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => BrokerResponse::err(502, e.to_string()),
                // The broker finishes a call it has begun.
                Err(_) => BrokerResponse::err(504, "no answer in time; it may still take effect"),
            }
        };
        if resp.status == 401 {
            // The answer to the batch is a 200, so the gate does not see it.
            state.proofs.forget(&cookie);
        }
        results.push(json!({
            "id": item.id,
            "ok": resp.ok,
            "status": resp.status,
            "result": resp.result,
            "error": resp.error,
            "requires_confirm": resp.requires_confirm,
            "confirm_id": resp.confirm_id,
            "audit_violation": resp.audit_violation,
        }));
    }

    let mut r = (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "results": results,
        })),
    )
        .into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

#[derive(Debug, Deserialize)]
struct NativeCommandRunBody {
    section_id: String,
    #[serde(default)]
    extra_args: String,
    /// Broker-issued confirmation that the Trusted Shell approved through
    /// `POST /api/confirm` for exactly this request.
    #[serde(default)]
    confirm_id: Option<String>,
}

async fn api_native_command_run<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    Json(body): Json<NativeCommandRunBody>,
) -> Response {
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, false) {
        return api_error(StatusCode::FORBIDDEN, "cross-origin command blocked");
    }
    let (Some(cookie), Some(csrf)) = (extract_session_cookie(&headers), extract_csrf(&headers))
    else {
        return api_error(StatusCode::UNAUTHORIZED, "missing session or CSRF token");
    };
    match state
        .broker
        .send(BrokerRequest::RunConfiguredCommand {
            cookie,
            csrf,
            section_id: body.section_id,
            extra_args: body.extra_args,
            confirm_id: body.confirm_id,
        })
        .await
    {
        Ok(r) => broker_json_response(r),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct CgiExecBody {
    command: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

async fn api_app_exec<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(app_id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    ext: Extensions,
    Json(body): Json<CgiExecBody>,
) -> Response {
    if !is_valid_app_id(&app_id) {
        return api_error(StatusCode::BAD_REQUEST, "invalid app_id");
    }
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, false) {
        return api_error(StatusCode::FORBIDDEN, "cross-origin exec blocked");
    }
    let (Some(cookie), Some(csrf)) = (extract_session_cookie(&headers), extract_csrf(&headers))
    else {
        return api_error(StatusCode::UNAUTHORIZED, "missing session or CSRF token");
    };
    match state
        .broker
        .send(BrokerRequest::CgiExec {
            cookie,
            csrf,
            app_id,
            command: body.command,
            args: body.args,
            timeout_secs: body.timeout_secs,
            connection: ext.get::<Connection>().copied(),
        })
        .await
    {
        Ok(r) => broker_json_response(r),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

#[derive(Debug, Deserialize)]
struct DownloadTicketBody {
    path: String,
    #[serde(default)]
    filename: String,
}

async fn api_download_ticket<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(app_id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    Json(body): Json<DownloadTicketBody>,
) -> Response {
    if !is_valid_app_id(&app_id) {
        return api_error(StatusCode::BAD_REQUEST, "invalid app_id");
    }
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, false) {
        return api_error(StatusCode::FORBIDDEN, "cross-origin download blocked");
    }
    let (Some(cookie), Some(csrf)) = (extract_session_cookie(&headers), extract_csrf(&headers))
    else {
        return api_error(StatusCode::UNAUTHORIZED, "missing session or CSRF token");
    };

    let auth = match state
        .broker
        .send(BrokerRequest::AuthorizeDownload {
            cookie: cookie.clone(),
            csrf,
            app_id: app_id.clone(),
            path: body.path,
        })
        .await
    {
        Ok(r) => r,
        Err(e) => return api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    if !auth.ok {
        return broker_json_response(auth);
    }
    let Some(res) = auth.result else {
        return api_error(StatusCode::BAD_GATEWAY, "malformed authorize response");
    };
    let (Some(path), Some(size), Some(dev), Some(ino)) = (
        res.get("path").and_then(Value::as_str),
        res.get("size").and_then(Value::as_u64),
        res.get("dev").and_then(Value::as_u64),
        res.get("ino").and_then(Value::as_u64),
    ) else {
        return api_error(StatusCode::BAD_GATEWAY, "incomplete download metadata");
    };

    let filename = if body.filename.is_empty() {
        path.to_owned()
    } else {
        body.filename
    };
    let ticket = {
        let mut store = state.tickets.lock().await;
        match store.issue(
            &cookie,
            app_id,
            path.to_owned(),
            dev,
            ino,
            size,
            filename,
            Instant::now(),
        ) {
            Ok(id) => id,
            Err(e) => return api_error(StatusCode::TOO_MANY_REQUESTS, e),
        }
    };
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "ok": true,
            "result": { "ticket": ticket, "size": size }
        })),
    )
        .into_response()
}

async fn api_download_stream<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(ticket_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(cookie) = extract_session_cookie(&headers) else {
        return api_error(StatusCode::UNAUTHORIZED, "not authenticated");
    };
    let ticket = {
        let mut store = state.tickets.lock().await;
        store.take(&ticket_id, &cookie, Instant::now())
    };
    let Some(ticket) = ticket else {
        return api_error(
            StatusCode::NOT_FOUND,
            "download ticket expired, invalid, or already consumed",
        );
    };

    let filename = ticket.filename.clone();
    // Pseudo-files (/proc, /sys) report st_size == 0 or 4096 while streaming
    // dynamic bytes; omit Content-Length so chunked/HTTP2 framing delivers the
    // full payload without truncation.
    let is_pseudo_fs = ticket.path.starts_with("/proc/") || ticket.path.starts_with("/sys/");
    let declared = (!is_pseudo_fs && ticket.size > 0).then_some(ticket.size);
    let stream_state = (Arc::clone(&state), cookie, ticket, 0u64, false);

    let body_stream = stream::unfold(stream_state, move |(st, ck, tk, offset, done)| async move {
        // A log grows while it is sent. A browser drops a download that
        // brings more than the declared length.
        let left = declared.map_or(u64::MAX, |size| size.saturating_sub(offset));
        if done || left == 0 {
            return None;
        }
        let resp = st
            .broker
            .send(BrokerRequest::ReadDownloadChunk {
                cookie: ck.clone(),
                app_id: tk.app_id.clone(),
                path: tk.path.clone(),
                expected_dev: tk.dev,
                expected_ino: tk.ino,
                offset,
                max_len: usize::try_from(left)
                    .map_or(DOWNLOAD_CHUNK_BYTES, |left| left.min(DOWNLOAD_CHUNK_BYTES)),
            })
            .await;

        let Ok(br) = resp else {
            return Some((
                Err(std::io::Error::other("broker stream interrupted")),
                (st, ck, tk, offset, true),
            ));
        };
        if !br.ok {
            return Some((
                Err(std::io::Error::other(
                    br.error.unwrap_or_else(|| "download chunk denied".into()),
                )),
                (st, ck, tk, offset, true),
            ));
        }
        let res = br.result?;
        let b64 = res.get("data_b64").and_then(Value::as_str).unwrap_or("");
        let eof = res.get("eof").and_then(Value::as_bool).unwrap_or(true);
        let bytes = match BASE64.decode(b64.as_bytes()) {
            Ok(b) => b,
            Err(_) => {
                return Some((
                    Err(std::io::Error::other("invalid chunk encoding")),
                    (st, ck, tk, offset, true),
                ));
            }
        };
        let next_offset = offset.saturating_add(bytes.len() as u64);
        if bytes.is_empty() && eof {
            return None;
        }
        Some((Ok(Bytes::from(bytes)), (st, ck, tk, next_offset, eof)))
    });

    let mut resp = Response::new(Body::from_stream(body_stream));
    *resp.status_mut() = StatusCode::OK;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        h.insert(header::CONTENT_DISPOSITION, cd);
    }
    if let Some(size) = declared {
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(size));
    }
    resp
}

async fn api_app_upload<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(app_id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    mut multipart: Multipart,
) -> Response {
    if !is_valid_app_id(&app_id) {
        return api_error(StatusCode::BAD_REQUEST, "invalid app_id");
    }
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, false) {
        return api_error(StatusCode::FORBIDDEN, "cross-origin upload blocked");
    }
    let (Some(cookie), Some(csrf)) = (extract_session_cookie(&headers), extract_csrf(&headers))
    else {
        return api_error(StatusCode::UNAUTHORIZED, "missing session or CSRF token");
    };

    // Everything that can fail while the body is being received goes through
    // `receive_upload`; one place below then either commits the complete file
    // or aborts the staged upload. A broken or malformed body is never
    // committed. If this handler is dropped half-way, because the client has
    // left or its stream was cut, the guard in `staged` aborts the upload.
    let mut staged: Option<StagedUpload<B>> = None;
    let received =
        receive_upload(&state, &app_id, &cookie, &csrf, &mut multipart, &mut staged).await;

    match (received, staged) {
        (Ok(()), Some(upload)) => {
            let finished = state
                .broker
                .send(BrokerRequest::UploadFinish {
                    cookie,
                    upload_id: upload.id().to_owned(),
                })
                .await;
            match finished {
                Ok(r) => {
                    upload.settled();
                    broker_json_response(r)
                }
                Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
            }
        }
        (Ok(()), None) => api_error(StatusCode::BAD_REQUEST, "no `filedata` field received"),
        (Err(resp), Some(upload)) => {
            upload.abort().await;
            resp
        }
        (Err(resp), None) => resp,
    }
}

/// An upload that the broker has staged. Unless it was finished or aborted,
/// dropping this aborts it: the broker has few places for uploads and would
/// keep this one, with its file, until the upload times out.
struct StagedUpload<B: BrokerClient> {
    state: Arc<AppState<B>>,
    cookie: String,
    upload_id: Option<String>,
}

impl<B: BrokerClient> StagedUpload<B> {
    /// Asks the broker for an upload. The request has a task of its own: if
    /// the client leaves before the answer is here, the task still receives
    /// it, and with it the id that the abort needs.
    async fn begin(
        state: &Arc<AppState<B>>,
        cookie: &str,
        req: BrokerRequest,
    ) -> Result<Self, Response> {
        let state = Arc::clone(state);
        let cookie = cookie.to_owned();
        let task = tokio::spawn(async move {
            let begin = match state.broker.send(req).await {
                Ok(r) => r,
                Err(e) => return Err(api_error(StatusCode::BAD_GATEWAY, e.to_string())),
            };
            if !begin.ok {
                return Err(broker_json_response(begin));
            }
            let upload_id = begin
                .result
                .as_ref()
                .and_then(|v| v.get("upload_id"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            if upload_id.is_none() {
                return Err(api_error(StatusCode::BAD_GATEWAY, "missing upload_id"));
            }
            Ok(Self {
                state,
                cookie,
                upload_id,
            })
        });
        task.await
            .unwrap_or_else(|e| Err(api_error(StatusCode::BAD_GATEWAY, e.to_string())))
    }

    fn id(&self) -> &str {
        self.upload_id.as_deref().unwrap_or_default()
    }

    /// The broker has answered the request to finish: nothing is left to abort.
    fn settled(mut self) {
        self.upload_id = None;
    }

    async fn abort(mut self) {
        let _ = self
            .state
            .broker
            .send(BrokerRequest::UploadAbort {
                cookie: self.cookie.clone(),
                upload_id: self.id().to_owned(),
            })
            .await;
        // Not before the answer: this may be dropped while it waits.
        self.upload_id = None;
    }
}

impl<B: BrokerClient> Drop for StagedUpload<B> {
    fn drop(&mut self) {
        let Some(upload_id) = self.upload_id.take() else {
            return;
        };
        // Without a runtime the process is on its way out.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let state = Arc::clone(&self.state);
        let cookie = std::mem::take(&mut self.cookie);
        runtime.spawn(async move {
            let _ = state
                .broker
                .send(BrokerRequest::UploadAbort { cookie, upload_id })
                .await;
        });
    }
}

/// Largest accepted text field (`filename`, `mode`, `confirm_id`) of an upload form.
const MAX_UPLOAD_TEXT_FIELD_BYTES: usize = 4096;

/// Maps a multipart/body failure to a client error response.
fn multipart_error(e: &axum::extract::multipart::MultipartError) -> Response {
    let status = e.status();
    let status = if status.is_client_error() {
        status
    } else {
        StatusCode::BAD_REQUEST
    };
    api_error(status, format!("upload body rejected: {}", e.body_text()))
}

async fn read_upload_text_field(
    field: &mut axum::extract::multipart::Field<'_>,
) -> Result<String, Response> {
    let mut data: Vec<u8> = Vec::new();
    loop {
        match field.chunk().await {
            Ok(Some(chunk)) => {
                if data.len() + chunk.len() > MAX_UPLOAD_TEXT_FIELD_BYTES {
                    return Err(api_error(
                        StatusCode::BAD_REQUEST,
                        "upload form field is too long",
                    ));
                }
                data.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => return Err(multipart_error(&e)),
        }
    }
    String::from_utf8(data)
        .map(|t| t.trim().to_owned())
        .map_err(|_| api_error(StatusCode::BAD_REQUEST, "upload form field is not UTF-8"))
}

/// Receives the multipart body of an upload and streams the single file part
/// to the broker. `staged` is set as soon as the broker has staged a file,
/// so the caller can abort it whenever this returns an error.
async fn receive_upload<B: BrokerClient>(
    state: &Arc<AppState<B>>,
    app_id: &str,
    cookie: &str,
    csrf: &str,
    multipart: &mut Multipart,
    staged: &mut Option<StagedUpload<B>>,
) -> Result<(), Response> {
    let mut dest_path: Option<String> = None;
    let mut mode: Option<u32> = None;
    let mut confirm_id: Option<String> = None;

    loop {
        let mut field = match multipart.next_field().await {
            Ok(Some(field)) => field,
            Ok(None) => return Ok(()),
            Err(e) => return Err(multipart_error(&e)),
        };
        let name = field.name().unwrap_or("").to_owned();
        match name.as_str() {
            "filename" | "path" | "chmod" | "mode" | "confirm_id" => {
                if staged.is_some() {
                    return Err(api_error(
                        StatusCode::BAD_REQUEST,
                        "upload form fields must precede `filedata`",
                    ));
                }
                let txt = read_upload_text_field(&mut field).await?;
                match name.as_str() {
                    "filename" | "path" => dest_path = Some(txt),
                    "confirm_id" => confirm_id = Some(txt),
                    _ => mode = u32::from_str_radix(txt.trim_start_matches("0o"), 8).ok(),
                }
            }
            "filedata" | "file" => {
                if staged.is_some() {
                    return Err(api_error(
                        StatusCode::BAD_REQUEST,
                        "exactly one `filedata` part is allowed",
                    ));
                }
                let Some(dest) = dest_path.clone() else {
                    return Err(api_error(
                        StatusCode::BAD_REQUEST,
                        "multipart form must provide `filename`/`path` before `filedata`",
                    ));
                };
                let begin = BrokerRequest::UploadBegin {
                    cookie: cookie.to_owned(),
                    csrf: csrf.to_owned(),
                    app_id: app_id.to_owned(),
                    dest_path: dest,
                    mode,
                    confirm_id: confirm_id.clone(),
                };
                let upload = StagedUpload::begin(state, cookie, begin).await?;
                let uid = upload.id().to_owned();
                *staged = Some(upload);

                // Stream chunks directly to broker without buffering the full file in RAM.
                let mut buf = Vec::with_capacity(UPLOAD_CHUNK_BYTES);
                loop {
                    let chunk = match field.chunk().await {
                        Ok(Some(chunk)) => chunk,
                        Ok(None) => break,
                        // The client went away or sent a malformed body mid-file.
                        Err(e) => return Err(multipart_error(&e)),
                    };
                    let mut slice = chunk.as_ref();
                    while !slice.is_empty() {
                        let room = UPLOAD_CHUNK_BYTES - buf.len();
                        let take = room.min(slice.len());
                        buf.extend_from_slice(&slice[..take]);
                        slice = &slice[take..];
                        if buf.len() == UPLOAD_CHUNK_BYTES {
                            send_upload_chunk(state, cookie, &uid, &buf).await?;
                            buf.clear();
                        }
                    }
                }
                if !buf.is_empty() {
                    send_upload_chunk(state, cookie, &uid, &buf).await?;
                }
            }
            _ => {}
        }
    }
}

async fn send_upload_chunk<B: BrokerClient>(
    state: &AppState<B>,
    cookie: &str,
    upload_id: &str,
    data: &[u8],
) -> Result<(), Response> {
    match state
        .broker
        .send(BrokerRequest::UploadChunk {
            cookie: cookie.to_owned(),
            upload_id: upload_id.to_owned(),
            data_b64: BASE64.encode(data),
        })
        .await
    {
        Ok(r) if r.ok => Ok(()),
        Ok(r) => Err(broker_json_response(r)),
        Err(e) => Err(api_error(StatusCode::BAD_GATEWAY, e.to_string())),
    }
}

#[derive(Debug, Deserialize)]
struct InspectBackupBody {
    staged_path: String,
}

async fn api_inspect_backup<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(app_id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    Json(body): Json<InspectBackupBody>,
) -> Response {
    if !is_valid_app_id(&app_id) {
        return api_error(StatusCode::BAD_REQUEST, "invalid app_id");
    }
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, false) {
        return api_error(StatusCode::FORBIDDEN, "cross-origin backup inspect blocked");
    }
    let (Some(cookie), Some(csrf)) = (extract_session_cookie(&headers), extract_csrf(&headers))
    else {
        return api_error(StatusCode::UNAUTHORIZED, "missing session or CSRF token");
    };
    match state
        .broker
        .send(BrokerRequest::InspectBackup {
            cookie,
            csrf,
            app_id,
            staged_path: body.staged_path,
        })
        .await
    {
        Ok(r) => broker_json_response(r),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Native Plugin SDK routes (declarative manifests + Unix-socket plugins)
// ---------------------------------------------------------------------------

async fn api_plugins_list<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
) -> Response {
    let Some(cookie) = extract_session_cookie(&headers) else {
        return api_error(StatusCode::UNAUTHORIZED, "not authenticated");
    };
    let check = match state
        .broker
        .send(BrokerRequest::SessionInfo {
            cookie,
            touch: false,
        })
        .await
    {
        Ok(r) => r,
        Err(e) => return api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    if !check.ok {
        return broker_json_response(check);
    }
    let list = state
        .plugins
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .summaries();
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"ok": true, "plugins": list})),
    )
        .into_response()
}

async fn api_plugin_manifest<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(plugin_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    if !is_valid_app_id(&plugin_id) {
        return api_error(StatusCode::BAD_REQUEST, "invalid plugin_id");
    }
    let Some(cookie) = extract_session_cookie(&headers) else {
        return api_error(StatusCode::UNAUTHORIZED, "not authenticated");
    };
    let check = match state
        .broker
        .send(BrokerRequest::SessionInfo {
            cookie,
            touch: false,
        })
        .await
    {
        Ok(r) => r,
        Err(e) => return api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    if !check.ok {
        return broker_json_response(check);
    }
    let manifest = state
        .plugins
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&plugin_id)
        // Not the manifest as it is: its paths are nobody's business.
        .map(|m| {
            json!({
                "id": m.id,
                "title": m.title,
                "route": m.route,
                "order": m.order,
                "replaces": m.replaces,
                "app_id": m.app_id,
                "required_acl": m.required_acl,
                "description": m.description,
                "sections": m.sections,
                "is_socket": m.kind.is_socket(),
                "has_ws": m.kind.ws_socket().is_some(),
                "has_static_ui": m.kind.static_dir().is_some(),
            })
        });
    match manifest {
        Some(m) => (
            StatusCode::OK,
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({"ok": true, "result": m})),
        )
            .into_response(),
        None => api_error(StatusCode::NOT_FOUND, "plugin not found"),
    }
}

#[derive(Debug, Deserialize)]
struct PluginTicketBody {
    #[serde(default)]
    requested_profile: Option<String>,
    #[serde(default)]
    confirm_id: Option<String>,
}

/// A signed ticket for one WebSocket session of a plugin. The broker decides
/// and signs; the gateway hands the answer on and could not make one.
async fn api_plugin_ws_ticket<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(plugin_id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    ext: Extensions,
    Json(body): Json<PluginTicketBody>,
) -> Response {
    if !is_valid_app_id(&plugin_id) {
        return api_error(StatusCode::BAD_REQUEST, "invalid plugin_id");
    }
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, true) {
        return api_error(StatusCode::FORBIDDEN, "cross-origin request blocked");
    }
    let (Some(cookie), Some(csrf)) = (extract_session_cookie(&headers), extract_csrf(&headers))
    else {
        return api_error(StatusCode::UNAUTHORIZED, "missing session or CSRF token");
    };
    let request = BrokerRequest::IssuePluginWsTicket {
        cookie,
        csrf,
        plugin_id,
        requested_profile: body.requested_profile,
        confirm_id: body.confirm_id,
        client_ip: client_ip_from_ext(&ext),
    };
    match state.broker.send(request).await {
        Ok(answer) => broker_json_response(answer),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }
}

async fn plugin_index<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(plugin_id): Path<String>,
    headers: HeaderMap,
    ext: Extensions,
) -> Response {
    plugin_page(&state, &plugin_id, "index.html", &headers, &ext).await
}

async fn plugin_file<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path((plugin_id, path)): Path<(String, String)>,
    headers: HeaderMap,
    ext: Extensions,
) -> Response {
    plugin_page(&state, &plugin_id, &path, &headers, &ext).await
}

/// One file of the pages that a plugin brings along.
async fn plugin_page<B: BrokerClient>(
    state: &AppState<B>,
    plugin_id: &str,
    path: &str,
    headers: &HeaderMap,
    ext: &Extensions,
) -> Response {
    let mut resp = match plugin_page_dir(state, plugin_id, headers).await {
        Ok(dir) => {
            let client = peer_ip_from_ext(ext);
            let resp =
                serve_file_below(&state.static_cache, client, &dir, path, "no-store", |_| {
                    None
                });
            match resp.status() {
                // "../" and the like, or a link that leads out of the
                // directory. There is nothing of that name.
                StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN => {
                    api_error(StatusCode::NOT_FOUND, "file not found")
                }
                _ => resp,
            }
        }
        Err(resp) => resp,
    };
    // Every answer, so that no text of an error becomes a page with rights.
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(PLUGIN_PAGE_CSP),
    );
    h.insert(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("SAMEORIGIN"),
    );
    resp
}

/// The directory with the pages of a plugin, for a live session.
async fn plugin_page_dir<B: BrokerClient>(
    state: &AppState<B>,
    plugin_id: &str,
    headers: &HeaderMap,
) -> Result<std::path::PathBuf, Response> {
    let Some(cookie) = extract_session_cookie(headers) else {
        return Err(api_error(StatusCode::UNAUTHORIZED, "not authenticated"));
    };
    let question = BrokerRequest::SessionInfo {
        cookie,
        touch: false,
    };
    match state.broker.send(question).await {
        Ok(info) if info.ok => {}
        Ok(info) => return Err(broker_json_response(info)),
        Err(e) => return Err(api_error(StatusCode::BAD_GATEWAY, e.to_string())),
    }
    let dir = state
        .plugins
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(plugin_id)
        .and_then(|m| m.kind.static_dir().map(str::to_owned))
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "the plugin has no pages"))?;
    luci_rs_plugin_sdk::resolve_static_dir(&state.config.plugins_dir, &dir).map_err(|e| {
        tracing::warn!(plugin = %plugin_id, "{e}");
        api_error(StatusCode::NOT_FOUND, "the pages of the plugin are missing")
    })
}

#[derive(Debug, Deserialize)]
struct PluginActionBody {
    action: String,
    #[serde(default)]
    payload: Value,
}

async fn api_plugin_action<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(plugin_id): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    scheme: RequestScheme,
    Json(body): Json<PluginActionBody>,
) -> Response {
    if !is_valid_app_id(&plugin_id) {
        return api_error(StatusCode::BAD_REQUEST, "invalid plugin_id");
    }
    if !validate_same_origin(&headers, &uri, scheme, &state.config.allowed_hosts, false) {
        return api_error(StatusCode::FORBIDDEN, "cross-origin plugin action blocked");
    }
    let (Some(cookie), Some(csrf)) = (extract_session_cookie(&headers), extract_csrf(&headers))
    else {
        return api_error(StatusCode::UNAUTHORIZED, "missing session or CSRF token");
    };

    let manifest = state
        .plugins
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&plugin_id)
        .cloned();
    let Some(manifest) = manifest else {
        return api_error(StatusCode::NOT_FOUND, "plugin not found");
    };
    let PluginKind::Socket { socket_path, .. } = manifest.kind else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "declarative plugins execute via /api/app/<app_id>/rpc",
        );
    };

    // Authorize through the broker before touching any external plugin socket:
    // session, CSRF token, and every ACL group the plugin requires. A plugin
    // that lists no group is bound to the group named by its `app_id`.
    let required_acl = if manifest.required_acl.is_empty() {
        vec![manifest.app_id.clone()]
    } else {
        manifest.required_acl.clone()
    };
    let auth = match state
        .broker
        .send(BrokerRequest::AuthorizePlugin {
            cookie,
            csrf,
            required_acl,
        })
        .await
    {
        Ok(r) => r,
        Err(e) => return api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    if !auth.ok {
        return broker_json_response(auth);
    }
    let Some(username) = auth
        .result
        .as_ref()
        .and_then(|v| v.get("username"))
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return api_error(StatusCode::BAD_GATEWAY, "broker returned no operator name");
    };
    let readonly = auth
        .result
        .as_ref()
        .and_then(|v| v.get("write"))
        .and_then(Value::as_bool)
        != Some(true);

    // Pass full request JSON in body over Unix socket (never in HTTP headers!).
    let req_wire = SocketPluginRequest {
        plugin_id: manifest.id,
        action: body.action,
        username,
        readonly,
        payload: body.payload,
    };
    match call_socket_plugin(&state.config.plugin_socket_root, &socket_path, &req_wire).await {
        Ok(resp) => {
            let status = if resp.ok {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            };
            (status, [(header::CACHE_CONTROL, "no-store")], Json(resp)).into_response()
        }
        Err((told, why)) => {
            tracing::warn!(plugin = %plugin_id, "{told}: {why}");
            api_error(StatusCode::BAD_GATEWAY, told)
        }
    }
}

/// Asks the daemon of a plugin. An error is what the browser is told, and what
/// is for the log only: paths and messages of the system.
async fn call_socket_plugin(
    socket_root: &std::path::Path,
    socket_path: &str,
    req: &SocketPluginRequest,
) -> Result<SocketPluginResponse, (&'static str, String)> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::sync::Semaphore;

    const MAX_PLUGIN_RESP_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
    const NO_ANSWER: &str = "the plugin gave no proper answer";
    // A daemon that is slow keeps each request, its socket and its answer for
    // up to 15 s. Without a limit one page could take every descriptor of the
    // gateway.
    static PLACES: Semaphore = Semaphore::const_new(32);
    let mut line = serde_json::to_vec(req).map_err(|e| ("invalid request", e.to_string()))?;
    line.push(b'\n');

    let fut = async {
        // The semaphore is never closed.
        let _place = PLACES.acquire().await;
        let mut stream = plugin_ws::connect(socket_root, socket_path)
            .await
            .map_err(|e| ("the plugin is not running", e))?;
        stream
            .write_all(&line)
            .await
            .map_err(|e| (NO_ANSWER, format!("write failed: {e}")))?;

        let mut reader = BufReader::new(stream.take((MAX_PLUGIN_RESP_BYTES + 1) as u64));
        let mut buf = Vec::new();
        reader
            .read_until(b'\n', &mut buf)
            .await
            .map_err(|e| (NO_ANSWER, format!("read failed: {e}")))?;
        if buf.len() > MAX_PLUGIN_RESP_BYTES {
            let why = format!("{} bytes without an end", buf.len());
            return Err(("plugin response exceeded 2 MiB limit", why));
        }
        serde_json::from_slice::<SocketPluginResponse>(&buf)
            // Not the text of the error: it may repeat all of the answer.
            .map_err(|e| (NO_ANSWER, format!("{:?} error in its JSON", e.classify())))
    };

    tokio::time::timeout(Duration::from_secs(15), fut)
        .await
        .map_err(|_| ("plugin timed out", "nothing within 15 s".to_owned()))?
}
