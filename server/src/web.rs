use super::*;
use axum::{
    Json, Router,
    extract::DefaultBodyLimit,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
const HOST: &str = "127.0.0.1:17841";
fn header_value<'a>(h: &'a HeaderMap, name: &str) -> &'a str {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
}
async fn api(h: HeaderMap, Json(action): Json<Value>) -> Response {
    if header_value(&h, "origin") != format!("http://{HOST}")
        || header_value(&h, "x-gateway") != "1"
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let session = header_value(&h, "cookie")
        .split(';')
        .find_map(|p| p.trim().strip_prefix("gw_lab="))
        .unwrap_or_default()
        .to_owned();
    let result = tokio::task::spawn_blocking(move || {
        rpc("engine", json!({"action":action,"session":session})).ok()
    })
    .await;
    let Ok(Some(mut v)) = result else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if let Some(id) = v.get_mut("cookie").map(Value::take) {
        let Some(id) = id.as_str() else {
            return StatusCode::BAD_GATEWAY.into_response();
        };
        if id.len() > 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return StatusCode::BAD_GATEWAY.into_response();
        }
        return (
            [(
                header::SET_COOKIE,
                format!(
                    "gw_lab={id}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
                    if id.is_empty() { 0 } else { 900 }
                ),
            )],
            Json(json!({"ok":true})),
        )
            .into_response();
    }
    let code = match v["error"].as_str() {
        Some("login") => StatusCode::UNAUTHORIZED,
        Some(_) => StatusCode::FORBIDDEN,
        None => StatusCode::OK,
    };
    (code, Json(v)).into_response()
}
async fn asset(uri: axum::http::Uri) -> Response {
    let (p, mime) = match uri.path() {
        "/" => ("index.html", "text/html; charset=utf-8"),
        "/ui.js" => ("ui.js", "text/javascript"),
        "/boot.js" => ("boot.js", "text/javascript"),
        "/ui_bg.wasm" => ("ui_bg.wasm", "application/wasm"),
        "/app.css" => ("app.css", "text/css"),
        "/gateway.svg" => ("gateway.svg", "image/svg+xml"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    match fs::read(format!("static/{p}")) {
        Ok(b) => ([(header::CONTENT_TYPE, mime)], b).into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}
#[tokio::main(worker_threads = 2)]
pub async fn run() -> Result<()> {
    let app = Router::new()
        .route("/api/v1", post(api))
        .fallback(get(asset))
        .layer(DefaultBodyLimit::max(8192))
        .layer(axum::middleware::from_fn(security_headers));
    axum::serve(tokio::net::TcpListener::bind(HOST).await?, app).await?;
    Ok(())
}

async fn security_headers(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    if header_value(req.headers(), "host") != HOST {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut r = next.run(req).await;
    for (k, v) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        (
            "content-security-policy",
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
    ] {
        r.headers_mut().insert(k, v.parse().unwrap());
    }
    r
}
