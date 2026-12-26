//! HTTP/2 + HTTP/1.1 Axum router for `luci-rs` gateway:
//! - Unified Host header validator & HTTP -> HTTPS redirector (zero open-redirect)
//! - Trusted App Shell, embedded themes, and null-origin per-app Sandbox containers
//! - Auth, Bootstrap, `.lmo` i18n, Theme (`luci.main.accent`), UCI Pending, App RPC
//! - Streaming single-use Download Tickets, Streaming Upload, CGI Exec, Backup Inspect
//! - Authenticated WebSocket proxy (`/ws/app/{app_id}`)

use crate::assets::{
    discover_status_cards, render_sandbox_html, serve_embedded_asset, serve_luci_static, SHELL_HTML,
};
use crate::broker_client::BrokerClient;
use crate::config::GatewayConfig;
use crate::js_wrap::{ModuleWrapper, WrapError};
use crate::search::SearchIndex;
use crate::security::{
    build_clear_cookie, build_session_cookie, extract_request_host, extract_session_cookie,
    is_valid_app_id, sandbox_csp, shell_csp, validate_host_header, validate_same_origin,
    DownloadTicketStore, RequestScheme,
};
use crate::tls::CertMeta;
use crate::ws_proxy::ws_app_handler;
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
use luci_rs_broker::protocol::{BrokerRequest, BrokerResponse};
use luci_rs_lmo::negotiate::negotiate as negotiate_language;
use luci_rs_lmo::{discover_languages, Catalog};
use luci_rs_plugin_sdk::{PluginKind, PluginRegistry, SocketPluginRequest, SocketPluginResponse};
use luci_rs_policy::{AclSet, MenuIndex};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tokio::sync::Mutex;

const DOWNLOAD_CHUNK_BYTES: usize = 128 * 1024;
const UPLOAD_CHUNK_BYTES: usize = 128 * 1024;
const MAX_UPLOAD_BODY_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug)]
pub struct AppState<B: BrokerClient> {
    pub config: GatewayConfig,
    pub broker: B,
    pub menu: RwLock<MenuIndex>,
    pub search: RwLock<SearchIndex>,
    pub excluded_routes: RwLock<HashSet<String>>,
    pub plugins: RwLock<PluginRegistry>,
    pub languages: RwLock<Vec<String>>,
    pub catalogs: RwLock<HashMap<String, Arc<Catalog>>>,
    pub js_wrapper: ModuleWrapper,
    pub tickets: Mutex<DownloadTicketStore>,
    pub cert_meta: RwLock<Option<CertMeta>>,
}

impl<B: BrokerClient> AppState<B> {
    pub fn new(config: GatewayConfig, broker: B, cert_meta: Option<CertMeta>) -> Self {
        let (acls, _acl_errs) = AclSet::load_dir(&config.acl_dir);
        let (mut menu, _errs) = MenuIndex::load_dir(&config.menu_dir);
        menu.register_builtin_native_modules(&acls);
        let (plugins, _p_errs) = PluginRegistry::load_dir(&config.plugins_dir);
        plugins.apply_to_menu(&mut menu);
        let languages = discover_languages(&config.lmo_dir);
        let search = SearchIndex::build(&menu, &config.www_root);
        let js_wrapper = ModuleWrapper::new(&config.www_root);
        Self {
            config,
            broker,
            menu: RwLock::new(menu),
            search: RwLock::new(search),
            excluded_routes: RwLock::new(HashSet::new()),
            plugins: RwLock::new(plugins),
            languages: RwLock::new(languages),
            catalogs: RwLock::new(HashMap::new()),
            js_wrapper,
            tickets: Mutex::new(DownloadTicketStore::default()),
            cert_meta: RwLock::new(cert_meta),
        }
    }

    /// Hot-reloads `menu.d`, native plugin manifests, and `.lmo` catalogs.
    pub fn reload_metadata(&self, next_cert_meta: Option<CertMeta>) {
        let (acls, _acl_errs) = AclSet::load_dir(&self.config.acl_dir);
        let (mut menu, _errs) = MenuIndex::load_dir(&self.config.menu_dir);
        menu.register_builtin_native_modules(&acls);
        let (plugins, _p_errs) = PluginRegistry::load_dir(&self.config.plugins_dir);
        plugins.apply_to_menu(&mut menu);
        let langs = discover_languages(&self.config.lmo_dir);
        let search = SearchIndex::build(&menu, &self.config.www_root);
        *self.menu.write().unwrap_or_else(|e| e.into_inner()) = menu;
        *self.search.write().unwrap_or_else(|e| e.into_inner()) = search;
        *self.plugins.write().unwrap_or_else(|e| e.into_inner()) = plugins;
        *self.languages.write().unwrap_or_else(|e| e.into_inner()) = langs;
        self.catalogs
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        if let Some(meta) = next_cert_meta {
            *self.cert_meta.write().unwrap_or_else(|e| e.into_inner()) = Some(meta);
        }
    }

    fn load_catalog(&self, lang: &str) -> Arc<Catalog> {
        if lang == "en" {
            return Arc::new(Catalog::new("en"));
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
        let cat = Arc::new(
            Catalog::load_dir(&self.config.lmo_dir, lang).unwrap_or_else(|_| Catalog::new(lang)),
        );
        self.catalogs
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(lang.to_owned(), Arc::clone(&cat));
        cat
    }
}

/// Builds the full `luci-rs` Axum router with Host validation middleware.
pub fn build_router<B: BrokerClient>(state: Arc<AppState<B>>) -> Router {
    let upload_route = Router::new()
        .route("/api/app/{app_id}/upload", post(api_app_upload::<B>))
        .layer(DefaultBodyLimit::max(MAX_UPLOAD_BODY_BYTES));

    Router::new()
        .route("/", get(shell_index))
        .route("/favicon.ico", get(favicon_handler))
        .route("/assets/{*path}", get(embedded_asset))
        .route("/luci-static/{*path}", get(luci_static_handler::<B>))
        .route("/sandbox/luci.js", get(sandbox_luci_runtime_handler::<B>))
        .route("/sandbox/app/{app_id}", get(sandbox_app_handler::<B>))
        .route("/sandbox/mod/{*path}", get(sandbox_mod_handler::<B>))
        .route("/api/health", get(api_health::<B>))
        .route("/api/auth/login", post(api_login::<B>))
        .route("/api/auth/logout", post(api_logout::<B>))
        .route("/api/auth/session", get(api_session_info::<B>))
        .route("/api/auth/sessions", get(api_list_sessions::<B>))
        .route("/api/auth/sessions/revoke", post(api_revoke_session::<B>))
        .route("/api/auth/verify", post(api_verify_password::<B>))
        .route("/api/bootstrap", get(api_bootstrap::<B>))
        .route("/api/search", get(api_search::<B>))
        .route("/api/i18n/{lang}", get(api_i18n::<B>))
        .route(
            "/api/theme",
            get(api_get_theme::<B>).post(api_set_theme::<B>),
        )
        .route(
            "/api/server/mode",
            get(api_get_server_mode::<B>).post(api_set_server_mode::<B>),
        )
        .route("/api/uci/pending", get(api_uci_pending::<B>))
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
        .route("/api/plugins", get(api_plugins_list::<B>))
        .route(
            "/api/plugins/{plugin_id}/manifest",
            get(api_plugin_manifest::<B>),
        )
        .route(
            "/api/plugins/{plugin_id}/action",
            post(api_plugin_action::<B>),
        )
        .route(
            "/api/app/{app_id}/download-ticket",
            post(api_download_ticket::<B>),
        )
        .route(
            "/api/app/{app_id}/inspect-backup",
            post(api_inspect_backup::<B>),
        )
        .route("/api/download/{ticket}", get(api_download_stream::<B>))
        .route("/ws/app/{app_id}", get(ws_app_handler::<B>))
        .merge(upload_route)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            host_validation_middleware::<B>,
        ))
        .with_state(state)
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
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert_with(|| HeaderValue::from_static("nosniff"));
    h.entry(header::REFERRER_POLICY)
        .or_insert_with(|| HeaderValue::from_static("no-referrer"));
    resp
}

fn broker_json_response(resp: BrokerResponse) -> Response {
    let code = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut r = (code, Json(resp)).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn api_error(status: StatusCode, msg: impl Into<String>) -> Response {
    let mut r = (status, Json(json!({"ok": false, "error": msg.into()}))).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn extract_csrf(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .map(str::to_owned)
}

fn client_ip_from_ext(ext: &Extensions) -> String {
    ext.get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_owned())
}

// ---------------------------------------------------------------------------
// Shell, Assets, and Sandbox routes
// ---------------------------------------------------------------------------

async fn shell_index() -> Response {
    let mut resp = (StatusCode::OK, SHELL_HTML).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    if let Ok(csp) = HeaderValue::from_str(shell_csp()) {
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
) -> Response {
    serve_luci_static(&state.config.www_root, &path)
}

#[derive(Debug, Deserialize)]
struct SandboxQuery {
    #[serde(default)]
    route: String,
    #[serde(default)]
    view: String,
    #[serde(default)]
    nonce: String,
}

async fn sandbox_app_handler<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(app_id): Path<String>,
    Query(q): Query<SandboxQuery>,
) -> Response {
    if !is_valid_app_id(&app_id) {
        return api_error(StatusCode::BAD_REQUEST, "invalid app_id");
    }
    let has_luci_base = state
        .config
        .www_root
        .join("luci-static")
        .join("resources")
        .join("luci.js")
        .is_file();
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
    if let Ok(csp) = HeaderValue::from_str(&sandbox_csp(&app_id)) {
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

async fn api_health<B: BrokerClient>(State(state): State<Arc<AppState<B>>>) -> Response {
    let broker_ok = state
        .broker
        .send(BrokerRequest::Ping)
        .await
        .is_ok_and(|r| r.ok);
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
) -> Response {
    if let Some(cookie) = extract_session_cookie(&headers) {
        let _ = state.broker.send(BrokerRequest::Logout { cookie }).await;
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
            cookie,
            touch: false,
        })
        .await
    {
        Ok(r) => broker_json_response(r),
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
    Json(body): Json<RevokeBody>,
) -> Response {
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
    ext: Extensions,
    Json(body): Json<VerifyBody>,
) -> Response {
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
    if !theme_resp.ok {
        return broker_json_response(theme_resp);
    }

    // The broker evaluates the menu `depends` (fs, uci, acl). `excluded` holds
    // for every session and also filters the search index; `denied` is what
    // this session's ACL groups do not cover.
    let mut excluded_routes = std::collections::HashSet::new();
    let mut hidden_routes = std::collections::HashSet::new();
    if let Ok(resp) = state
        .broker
        .send(BrokerRequest::FilterMenuRoutes {
            cookie: cookie.clone(),
        })
        .await
    {
        if resp.ok {
            let list = |key: &str| -> Vec<String> {
                resp.result
                    .as_ref()
                    .and_then(|r| r.get(key))
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default()
            };
            excluded_routes.extend(list("excluded"));
            hidden_routes.extend(list("denied"));
        }
    }
    hidden_routes.extend(excluded_routes.iter().cloned());

    *state
        .excluded_routes
        .write()
        .unwrap_or_else(|e| e.into_inner()) = excluded_routes;

    let menu_tree = state
        .menu
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .build_tree_excluding("admin", &hidden_routes);
    let available_langs = state
        .languages
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let accept_lang = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("en");
    let lang = negotiate_language(accept_lang, &available_langs).unwrap_or_else(|| "en".to_owned());
    let i18n = state.load_catalog(&lang).to_client_map();
    let status_cards = discover_status_cards(&state.config.www_root);

    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "result": {
                "menu": menu_tree,
                "status_cards": status_cards,
                "lang": lang,
                "available_languages": available_langs,
                "i18n": i18n,
                "theme": theme_resp.result,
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
    match state
        .broker
        .send(BrokerRequest::SessionInfo {
            cookie,
            touch: false,
        })
        .await
    {
        Ok(r) if r.ok => {}
        Ok(r) => return broker_json_response(r),
        Err(e) => return api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    }

    let catalog = if !sq.lang.is_empty()
        && sq.lang != "en"
        && sq.lang.len() <= 16
        && sq
            .lang
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Some(state.load_catalog(&sq.lang.to_ascii_lowercase()))
    } else {
        None
    };

    let excluded = state
        .excluded_routes
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let limit = sq.limit.unwrap_or(14).clamp(1, 30);
    let (total_docs, hits) = {
        let idx = state.search.read().unwrap_or_else(|e| e.into_inner());
        (
            idx.doc_count(),
            idx.query(&sq.q, catalog.as_deref(), &excluded, limit),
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

async fn api_i18n<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    Path(lang): Path<String>,
) -> Response {
    if lang.is_empty()
        || lang.len() > 16
        || !lang
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return api_error(StatusCode::BAD_REQUEST, "invalid language code");
    }
    let clean = lang.to_ascii_lowercase();
    let map = state.load_catalog(&clean).to_client_map();
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "public, max-age=300")],
        Json(json!({"ok": true, "lang": clean, "entries": map})),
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

async fn api_get_server_mode<B: BrokerClient>(
    State(state): State<Arc<AppState<B>>>,
    headers: HeaderMap,
) -> Response {
    let Some(cookie) = extract_session_cookie(&headers) else {
        return api_error(StatusCode::UNAUTHORIZED, "not authenticated");
    };
    let live_coexist = state.config.coexist;
    let live_https_port = state
        .config
        .listen_https
        .map(|a| a.port())
        .unwrap_or(if live_coexist { 8443 } else { 443 });
    match state
        .broker
        .send(BrokerRequest::GetServerMode { cookie })
        .await
    {
        Ok(mut r) => {
            if r.ok {
                if let Some(obj) = r.result.as_mut().and_then(Value::as_object_mut) {
                    obj.insert("live_coexist".into(), Value::Bool(live_coexist));
                    obj.insert("live_https_port".into(), json!(live_https_port));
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

#[derive(Debug, Default, Deserialize)]
struct UciOpBody {
    /// App on whose behalf the Trusted Shell acts; the shell's own identity
    /// when the operator used the pending-changes drawer.
    #[serde(default)]
    app_id: Option<String>,
    #[serde(default)]
    rollback: Option<bool>,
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
    uci_op_send(&state, BrokerRequest::UciConfirm { cookie, csrf }).await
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

const MAX_RPC_BATCH_SIZE: usize = 32;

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

/// Executes a LuCI JSON-RPC batch (`<= 32` calls) with independent Capability
/// Firewall + `rpcd` enforcement on every item in the batch.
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
            "RPC batch must contain between 1 and 32 calls",
        );
    }
    let (Some(cookie), Some(csrf)) = (extract_session_cookie(&headers), extract_csrf(&headers))
    else {
        return api_error(StatusCode::UNAUTHORIZED, "missing session or CSRF token");
    };

    let mut results = Vec::with_capacity(body.calls.len());
    for item in body.calls {
        let resp = match state
            .broker
            .send(BrokerRequest::AppRpc {
                cookie: cookie.clone(),
                csrf: csrf.clone(),
                app_id: app_id.clone(),
                object: item.object,
                method: item.method,
                params: item.params,
                confirm_id: item.confirm_id,
            })
            .await
        {
            Ok(r) => r,
            Err(e) => BrokerResponse::err(502, e.to_string()),
        };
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
    let content_len = ticket.size;
    let stream_state = (Arc::clone(&state), cookie, ticket, 0u64, false);

    let body_stream = stream::unfold(stream_state, |(st, ck, tk, offset, done)| async move {
        if done {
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
                max_len: DOWNLOAD_CHUNK_BYTES,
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
    if let Ok(cl) = HeaderValue::from_str(&content_len.to_string()) {
        h.insert(header::CONTENT_LENGTH, cl);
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

    let mut dest_path: Option<String> = None;
    let mut mode: Option<u32> = None;
    let mut confirm_id: Option<String> = None;
    let mut upload_id: Option<String> = None;

    while let Ok(Some(mut field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_owned();
        match name.as_str() {
            "filename" | "path" => {
                if let Ok(txt) = field.text().await {
                    dest_path = Some(txt.trim().to_owned());
                }
            }
            "chmod" | "mode" => {
                if let Ok(txt) = field.text().await {
                    let t = txt.trim();
                    mode = u32::from_str_radix(t.trim_start_matches("0o"), 8).ok();
                }
            }
            "confirm_id" => {
                if let Ok(txt) = field.text().await {
                    confirm_id = Some(txt.trim().to_owned());
                }
            }
            "filedata" | "file" => {
                let Some(dest) = dest_path.clone() else {
                    return api_error(
                        StatusCode::BAD_REQUEST,
                        "multipart form must provide `filename`/`path` before `filedata`",
                    );
                };
                let begin = match state
                    .broker
                    .send(BrokerRequest::UploadBegin {
                        cookie: cookie.clone(),
                        csrf: csrf.clone(),
                        app_id: app_id.clone(),
                        dest_path: dest,
                        mode,
                        confirm_id: confirm_id.clone(),
                    })
                    .await
                {
                    Ok(r) => r,
                    Err(e) => return api_error(StatusCode::BAD_GATEWAY, e.to_string()),
                };
                if !begin.ok {
                    return broker_json_response(begin);
                }
                let Some(uid) = begin
                    .result
                    .as_ref()
                    .and_then(|v| v.get("upload_id"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                else {
                    return api_error(StatusCode::BAD_GATEWAY, "missing upload_id");
                };
                upload_id = Some(uid.clone());

                // Stream chunks directly to broker without buffering the full file in RAM.
                let mut buf = Vec::with_capacity(UPLOAD_CHUNK_BYTES);
                while let Ok(Some(chunk)) = field.chunk().await {
                    let mut slice = chunk.as_ref();
                    while !slice.is_empty() {
                        let room = UPLOAD_CHUNK_BYTES - buf.len();
                        let take = room.min(slice.len());
                        buf.extend_from_slice(&slice[..take]);
                        slice = &slice[take..];
                        if buf.len() == UPLOAD_CHUNK_BYTES {
                            let res = state
                                .broker
                                .send(BrokerRequest::UploadChunk {
                                    cookie: cookie.clone(),
                                    upload_id: uid.clone(),
                                    data_b64: BASE64.encode(&buf),
                                })
                                .await;
                            buf.clear();
                            match res {
                                Ok(r) if r.ok => {}
                                Ok(r) => {
                                    let _ = state
                                        .broker
                                        .send(BrokerRequest::UploadAbort {
                                            cookie,
                                            upload_id: uid,
                                        })
                                        .await;
                                    return broker_json_response(r);
                                }
                                Err(e) => {
                                    let _ = state
                                        .broker
                                        .send(BrokerRequest::UploadAbort {
                                            cookie,
                                            upload_id: uid,
                                        })
                                        .await;
                                    return api_error(StatusCode::BAD_GATEWAY, e.to_string());
                                }
                            }
                        }
                    }
                }
                if !buf.is_empty() {
                    match state
                        .broker
                        .send(BrokerRequest::UploadChunk {
                            cookie: cookie.clone(),
                            upload_id: uid.clone(),
                            data_b64: BASE64.encode(&buf),
                        })
                        .await
                    {
                        Ok(r) if r.ok => {}
                        Ok(r) => {
                            let _ = state
                                .broker
                                .send(BrokerRequest::UploadAbort {
                                    cookie,
                                    upload_id: uid,
                                })
                                .await;
                            return broker_json_response(r);
                        }
                        Err(e) => {
                            let _ = state
                                .broker
                                .send(BrokerRequest::UploadAbort {
                                    cookie,
                                    upload_id: uid,
                                })
                                .await;
                            return api_error(StatusCode::BAD_GATEWAY, e.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let Some(uid) = upload_id else {
        return api_error(StatusCode::BAD_REQUEST, "no `filedata` field received");
    };
    match state
        .broker
        .send(BrokerRequest::UploadFinish {
            cookie,
            upload_id: uid,
        })
        .await
    {
        Ok(r) => broker_json_response(r),
        Err(e) => api_error(StatusCode::BAD_GATEWAY, e.to_string()),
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
    Json(body): Json<InspectBackupBody>,
) -> Response {
    if !is_valid_app_id(&app_id) {
        return api_error(StatusCode::BAD_REQUEST, "invalid app_id");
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
        .cloned();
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
    let PluginKind::Socket { socket_path } = manifest.kind else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "declarative plugins execute via /api/app/<app_id>/rpc",
        );
    };

    // Verify session + CSRF through broker before touching any external plugin socket.
    let auth = match state
        .broker
        .send(BrokerRequest::AppRpc {
            cookie: cookie.clone(),
            csrf,
            app_id: manifest.app_id.clone(),
            object: "session".into(),
            method: "access".into(),
            params: json!({"scope": "uci", "object": "luci", "function": "read"})
                .as_object()
                .cloned()
                .unwrap_or_default(),
            confirm_id: None,
        })
        .await
    {
        Ok(r) => r,
        Err(e) => return api_error(StatusCode::BAD_GATEWAY, e.to_string()),
    };
    if !auth.ok {
        return broker_json_response(auth);
    }
    let sess_info = state
        .broker
        .send(BrokerRequest::SessionInfo {
            cookie,
            touch: true,
        })
        .await
        .ok();
    let username = sess_info
        .and_then(|s| s.result)
        .and_then(|v| v.get("username").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| "unknown".into());

    // Pass full request JSON in body over Unix socket (never in HTTP headers!).
    let req_wire = SocketPluginRequest {
        plugin_id: manifest.id,
        action: body.action,
        username,
        payload: body.payload,
    };
    match call_socket_plugin(&socket_path, &req_wire).await {
        Ok(resp) => {
            let status = if resp.ok {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            };
            (status, [(header::CACHE_CONTROL, "no-store")], Json(resp)).into_response()
        }
        Err(msg) => api_error(StatusCode::BAD_GATEWAY, msg),
    }
}

async fn call_socket_plugin(
    socket_path: &str,
    req: &SocketPluginRequest,
) -> Result<SocketPluginResponse, String> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;

    const MAX_PLUGIN_RESP_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
    let mut line = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    line.push(b'\n');

    let fut = async {
        let mut stream = UnixStream::connect(socket_path)
            .await
            .map_err(|e| format!("plugin connect failed: {e}"))?;
        stream
            .write_all(&line)
            .await
            .map_err(|e| format!("plugin write failed: {e}"))?;
        stream.flush().await.map_err(|e| e.to_string())?;

        let mut reader = BufReader::new(stream.take((MAX_PLUGIN_RESP_BYTES + 1) as u64));
        let mut buf = Vec::new();
        reader
            .read_until(b'\n', &mut buf)
            .await
            .map_err(|e| format!("plugin read failed: {e}"))?;
        if buf.len() > MAX_PLUGIN_RESP_BYTES {
            return Err("plugin response exceeded 2 MiB limit".into());
        }
        serde_json::from_slice::<SocketPluginResponse>(&buf)
            .map_err(|e| format!("invalid plugin response JSON: {e}"))
    };

    tokio::time::timeout(std::time::Duration::from_secs(15), fut)
        .await
        .map_err(|_| "plugin timed out".to_owned())?
}
