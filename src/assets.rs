//! Static assets compiled into the binary.
use axum::http::header;
use axum::response::IntoResponse;

const APP_CSS: &str = include_str!("../static/app.css");
const APP_JS: &str = include_str!("../static/app.js");
/// Font Awesome Free icon subset (CC BY 4.0), built by scripts/build-icons.py.
const ICONS_SVG: &str = include_str!("../static/icons.svg");

/// The app icon's tile, used as logo and favicon.
const LOGO_PNG: &[u8] = include_bytes!("../static/logo.png");
/// Applies the saved light/dark choice before first paint (loaded without defer).
const THEME_JS: &str = include_str!("../static/theme.js");

pub async fn logo() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/png")], LOGO_PNG)
}

pub async fn theme_js() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], THEME_JS)
}

pub async fn css() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], APP_CSS)
}

pub async fn icons() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/svg+xml")], ICONS_SVG)
}

pub async fn js() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], APP_JS)
}
