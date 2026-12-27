pub(crate) mod authorize;
pub(crate) mod callback;
pub(crate) mod jwks;
pub(crate) mod login;
pub(crate) mod logout;
pub(crate) mod openid_config;
pub(crate) mod token;
pub(crate) mod userinfo;

use crate::endpoints::authorize::found_redirect;
use axum::Json;
use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::response::IntoResponse as _;
use axum::response::Response;

fn redirect_error(
    redirect_uri: &url::Url,
    error: &str,
    error_description: Option<&str>,
    state: Option<&str>,
) -> Response<axum::body::Body> {
    let mut redirect_uri = redirect_uri.clone();
    {
        let mut query_pairs = redirect_uri.query_pairs_mut();
        query_pairs.append_pair("error", error);
        if let Some(error_description) = error_description {
            query_pairs.append_pair("error_description", error_description);
        }
        if let Some(state) = state {
            query_pairs.append_pair("state", state);
        }
    }
    found_redirect(redirect_uri.as_str())
}

fn token_error(
    status: StatusCode,
    error: &str,
    error_description: &str,
) -> Response<axum::body::Body> {
    let mut response = (
        status,
        Json(serde_json::json!({
            "error": error,
            "error_description": error_description,
        })),
    )
        .into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        const { HeaderValue::from_static("no-store") },
    );
    response.headers_mut().insert(
        axum::http::header::PRAGMA,
        const { HeaderValue::from_static("no-cache") },
    );
    response
}
