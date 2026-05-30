use axum::{
    body::Bytes,
    extract::{
        connect_info::ConnectInfo,
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::broadcast;
use sha2::{Digest, Sha256};
use chrono::Utc;

mod geoip;
mod credentials;
mod exploits;
mod db;
mod ignored;
mod proxy;

// Embed static files for release binary self-containment
const INDEX_HTML: &str = include_str!("../static/index.html");
const STYLE_CSS: &str = include_str!("../static/style.css");
const APP_JS: &str = include_str!("../static/bundle.js");

#[derive(Clone)]
struct AppState {
    db: db::DbService,
    geoip: Arc<geoip::GeoIpService>,
    exploits: Arc<exploits::ExploitMatcher>,
    ignored: Arc<ignored::IgnoredIps>,
    proxy: Arc<proxy::ProxyService>,
    ws_tx: broadcast::Sender<db::HoneypotRequest>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== Starting KNOCK-KNOX Honeypot & Dashboard ===");

    // 1. Initialize DB and Services
    let db = db::DbService::init().await?;
    let geoip = Arc::new(geoip::GeoIpService::init().await);
    let exploits = Arc::new(exploits::ExploitMatcher::init().await);
    let ignored = Arc::new(ignored::IgnoredIps::init());
    let proxy = Arc::new(proxy::ProxyService::init().await);

    // 2. Setup WebSocket Broadcast Channel
    let (ws_tx, _) = broadcast::channel::<db::HoneypotRequest>(100);

    let state = AppState {
        db,
        geoip,
        exploits,
        ignored,
        proxy,
        ws_tx,
    };

    // 3. Configure Ports from Environment Variables
    let honeypot_port = std::env::var("PORT_HONEYPOT")
        .unwrap_or_else(|_| "8080".to_string())
        .parse::<u16>()
        .unwrap_or(8080);

    let dashboard_port = std::env::var("PORT_DASHBOARD")
        .unwrap_or_else(|_| "8081".to_string())
        .parse::<u16>()
        .unwrap_or(8081);

    // 4. Build Servers
    let honeypot_router = Router::new()
        .fallback(honeypot_handler)
        .with_state(state.clone());

    let dashboard_router = Router::new()
        .route("/", get(serve_index))
        .route("/static/style.css", get(serve_style))
        .route("/static/bundle.js", get(serve_app))
        .route("/api/requests", get(get_requests))
        .route("/api/stats", get(get_stats))
        .route("/api/search", get(search_requests))
        .route("/ws", get(ws_handler))
        .with_state(state);

    // Bind listeners — use IPv6 wildcard ([::]:<port>) which also accepts IPv4
    // on dual-stack systems (IPV6_V6ONLY is false by default on Linux/macOS).
    let honeypot_addr = format!("[::]:{}", honeypot_port);
    let dashboard_addr = format!("[::]:{}", dashboard_port);

    println!("[Server] Starting Honeypot Server  on http://{}", honeypot_addr);
    println!("[Server] Starting Dashboard Server on http://{}", dashboard_addr);

    // Run concurrently in Tokio tasks
    let honeypot_listener = tokio::net::TcpListener::bind(&honeypot_addr).await?;
    let honeypot_server = axum::serve(
        honeypot_listener,
        honeypot_router.into_make_service_with_connect_info::<SocketAddr>(),
    );

    let dashboard_listener = tokio::net::TcpListener::bind(&dashboard_addr).await?;
    let dashboard_server = axum::serve(
        dashboard_listener,
        dashboard_router.into_make_service_with_connect_info::<SocketAddr>(),
    );

    let _ = tokio::join!(
        async {
            if let Err(e) = honeypot_server.await {
                eprintln!("[Honeypot] Server error: {}", e);
            }
        },
        async {
            if let Err(e) = dashboard_server.await {
                eprintln!("[Dashboard] Server error: {}", e);
            }
        }
    );

    Ok(())
}

// --- Honeypot Request Handler ---

async fn honeypot_handler(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<AppState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    // 1. Resolve source IP (Prefer X-Forwarded-For)
    // Unwrap IPv4-mapped IPv6 addresses (::ffff:x.x.x.x) so that a connection
    // from an IPv4 client through the dual-stack [::] listener is recorded as
    // plain IPv4 rather than the mapped form.
    let mut source_ip = match addr.ip() {
        IpAddr::V6(v6) => {
            match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            }
        }
        v4 => v4,
    };
    if let Some(xff) = headers.get("x-forwarded-for") {
        if let Ok(xff_str) = xff.to_str() {
            // Take the first IP if multiple exist
            if let Some(first_ip_str) = xff_str.split(',').next() {
                if let Ok(parsed_ip) = first_ip_str.trim().parse::<IpAddr>() {
                    // Also unwrap any mapped address that may arrive via XFF
                    source_ip = match parsed_ip {
                        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                            Some(v4) => IpAddr::V4(v4),
                            None => IpAddr::V6(v6),
                        },
                        v4 => v4,
                    };
                }
            }
        }
    }

    // 2. Fetch Cached Proxy Target Response
    let proxy_resp = state.proxy.get_response();

    // 3. Skip logging if IP is in the ignore list
    if state.ignored.is_ignored(source_ip) {
        return make_proxy_response(proxy_resp);
    }

    // 4. Assemble Request Telemetry
    let hostname = headers
        .get("host")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("unknown")
        .to_string();

    let path = uri.to_string();
    let payload_size = body.len() as i64;

    // Hash payload (SHA-256)
    let mut hasher = Sha256::new();
    hasher.update(&body);
    let payload_hash = format!("{:x}", hasher.finalize());

    // Payload threshold logging
    let payload = if payload_size <= 4096 {
        Some(String::from_utf8_lossy(&body).into_owned())
    } else {
        None
    };

    let user_agent = headers
        .get("user-agent")
        .and_then(|ua| ua.to_str().ok())
        .unwrap_or("unknown")
        .to_string();

    // 5. Parse Credentials
    let mut header_map = HashMap::new();
    for (name, val) in &headers {
        if let Ok(val_str) = val.to_str() {
            header_map.insert(name.as_str().to_string(), val_str.to_string());
        }
    }
    
    let query_str = uri.query().unwrap_or("");
    let creds = credentials::parse_credentials(&header_map, query_str, &body);

    // 6. Match Exploit Patterns
    let exploit = state.exploits.match_request(
        method.as_str(),
        &path,
        &user_agent,
        &body,
    );
    let (exploit_name, cve) = match exploit {
        Some((name, cve_opt)) => (Some(name), cve_opt),
        None => (None, None),
    };

    // 7. Resolve GeoIP Location
    let geo = state.geoip.resolve(source_ip);

    // 8. Log into Database
    let req = db::HoneypotRequest {
        id: 0, // Will be set by database
        timestamp: Utc::now().to_rfc3339(),
        hostname,
        source_ip: source_ip.to_string(),
        path,
        payload,
        payload_size,
        payload_hash,
        method: method.to_string(),
        user_agent,
        username: creds.username,
        password: creds.password,
        exploit_name,
        cve,
        country: geo.country,
        country_code: geo.country_code,
        isp: geo.isp,
        latitude: geo.latitude,
        longitude: geo.longitude,
    };

    if let Ok(logged_id) = state.db.log_request(&req).await {
        let mut final_req = req.clone();
        final_req.id = logged_id;

        // 9. Broadcast telemetry to all dashboard WebSockets
        let _ = state.ws_tx.send(final_req);
    }

    // 10. Return perfect mirror proxy response
    make_proxy_response(proxy_resp)
}

// Construct Axum response with identical headers and status
fn make_proxy_response(target: proxy::TargetResponse) -> Response {
    let mut response = Response::builder()
        .status(target.status);

    // Loop through mirror headers
    if let Some(headers) = response.headers_mut() {
        for (name, val) in &target.headers {
            if let Ok(header_name) = axum::http::header::HeaderName::from_bytes(name.as_bytes()) {
                if let Ok(header_value) = axum::http::HeaderValue::from_str(val) {
                    headers.insert(header_name, header_value);
                }
            }
        }
    }

    response.body(axum::body::Body::from(target.body)).unwrap()
}

// --- Dashboard Server Handlers ---

// Hot-reloading Static Files (or embedded fallback)

async fn serve_index() -> impl IntoResponse {
    let path = "static/index.html";
    let content = if std::path::Path::new(path).exists() {
        std::fs::read_to_string(path).unwrap_or_else(|_| INDEX_HTML.to_string())
    } else {
        INDEX_HTML.to_string()
    };
    axum::response::Html(content)
}

async fn serve_style() -> impl IntoResponse {
    let path = "static/style.css";
    let content = if std::path::Path::new(path).exists() {
        std::fs::read_to_string(path).unwrap_or_else(|_| STYLE_CSS.to_string())
    } else {
        STYLE_CSS.to_string()
    };
    
    Response::builder()
        .header("content-type", "text/css")
        .body(content)
        .unwrap()
}

async fn serve_app() -> impl IntoResponse {
    let path = "static/bundle.js";
    let content = if std::path::Path::new(path).exists() {
        std::fs::read_to_string(path).unwrap_or_else(|_| APP_JS.to_string())
    } else {
        APP_JS.to_string()
    };
    
    Response::builder()
        .header("content-type", "application/javascript")
        .body(content)
        .unwrap()
}

// API: Get last 50 requests
async fn get_requests(State(state): State<AppState>) -> impl IntoResponse {
    match state.db.get_recent_requests(50).await {
        Ok(reqs) => (StatusCode::OK, axum::Json(reqs)).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

// API: Get aggregates
async fn get_stats(State(state): State<AppState>) -> impl IntoResponse {
    match state.db.get_dashboard_stats().await {
        Ok(stats) => (StatusCode::OK, axum::Json(stats)).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

// API: Search database (up to 500 results)
#[derive(serde::Deserialize)]
struct SearchQuery {
    q: String,
}

async fn search_requests(
    State(state): State<AppState>,
    Query(params): Query<SearchQuery>,
) -> impl IntoResponse {
    match state.db.search_requests(&params.q, 500).await {
        Ok(reqs) => (StatusCode::OK, axum::Json(reqs)).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

// WebSocket handler
async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
) -> impl IntoResponse {
    ws.on_upgrade(|socket| handle_websocket_socket(socket, state))
}

async fn handle_websocket_socket(mut socket: WebSocket, state: AppState) {
    let mut rx = state.ws_tx.subscribe();
    println!("[WebSocket] New dashboard client connected.");

    // Loop listening to broadcasts
    loop {
        tokio::select! {
            // New request logged on honeypot
            Ok(req) = rx.recv() => {
                if let Ok(json_str) = serde_json::to_string(&req) {
                    if socket.send(Message::Text(json_str.into())).await.is_err() {
                        // Client disconnected
                        break;
                    }
                }
            }
            // Keep WebSocket connection alive and monitor for closing
            msg = socket.recv() => {
                match msg {
                    Some(Ok(Message::Close(_))) | None => {
                        break;
                    }
                    _ => {}
                }
            }
        }
    }
    println!("[WebSocket] Client disconnected.");
}
