use axum::{
    extract::{Json, Multipart},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::ServeDir;

use crate::analyzer;
use crate::block;

pub async fn start_server(port: u16) {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let app = Router::new()
        .route("/api/health", get(health))
        .route("/api/analyze", post(analyze))
        .route("/api/analyze-block", post(analyze_block))
        .layer(cors)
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

async fn analyze_block(mut multipart: Multipart) -> impl IntoResponse {
    let mut blk_data: Option<Vec<u8>> = None;
    let mut rev_data: Option<Vec<u8>> = None;
    let mut xor_data: Option<Vec<u8>> = None;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        match field.bytes().await {
            Ok(bytes) => {
                match name.as_str() {
                    "blk" => blk_data = Some(bytes.to_vec()),
                    "rev" => rev_data = Some(bytes.to_vec()),
                    "xor" => xor_data = Some(bytes.to_vec()),
                    _ => {}
                }
            }
            Err(e) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "ok": false,
                        "error": { "code": "UPLOAD_ERROR", "message": format!("Failed to read field: {}", e) }
                    })),
                );
            }
        }
    }

    let blk = match blk_data {
        Some(d) => d,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error": { "code": "MISSING_FIELD", "message": "Missing 'blk' file" }
                })),
            );
        }
    };

    let rev = match rev_data {
        Some(d) => d,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error": { "code": "MISSING_FIELD", "message": "Missing 'rev' file" }
                })),
            );
        }
    };

    let xor = match xor_data {
        Some(d) => d,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error": { "code": "MISSING_FIELD", "message": "Missing 'xor' file" }
                })),
            );
        }
    };

    match block::parse_block_file(&blk, &rev, &xor) {
        Ok(reports) => {
            (StatusCode::OK, Json(serde_json::to_value(reports).unwrap()))
        }
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::to_value(error).unwrap()),
        ),
    }
}
