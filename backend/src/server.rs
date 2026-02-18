use axum::{
    extract::Json,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use tower_http::services::ServeDir;

use crate::analyzer;

pub async fn start_server(port: u16) {
    let app = Router::new()
        .route("/api/health", get(health))
        .route("/api/analyze", post(analyze))
        .fallback_service(ServeDir::new("frontend/dist"));

    let addr = format!("127.0.0.1:{}", port);
    println!("http://{}", addr);

    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("Failed to bind address");

    axum::serve(listener, app)
        .await
        .expect("Server error");
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({ "ok": true }))
}

async fn analyze(body: String) -> impl IntoResponse {
    match analyzer::analyze_transaction(&body) {
        Ok(report) => (StatusCode::OK, Json(serde_json::to_value(report).unwrap())),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::to_value(error).unwrap()),
        ),
    }
}
