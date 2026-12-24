//! 简单本地 Bearer token 认证中间件。

use std::sync::Arc;

use axum::{
    Json,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::json;

use crate::services::mcp::server::McpInner;

pub async fn require_bearer(
    State(inner): State<Arc<McpInner>>,
    request: Request,
    next: Next,
) -> Response {
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim())
        .unwrap_or("");
    if inner.token_matches(token) {
        next.run(request).await
    } else {
        let body = Json(json!({
            "error": {
                "code": "unauthorized",
                "message": "missing or invalid bearer token",
            }
        }));
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            body,
        )
            .into_response()
    }
}
