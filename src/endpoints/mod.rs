pub(crate) mod account;
pub(crate) mod authorize;
pub(crate) mod callback;
pub(crate) mod jwks;
pub(crate) mod login;
pub(crate) mod logout;
pub(crate) mod openid_config;
pub(crate) mod token;
pub(crate) mod userinfo;

use anyhow::Context as _;
use axum::Json;
use axum::body::Body;
use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::response::IntoResponse as _;
use axum::response::Response;
use serde::Deserialize;
use serde::Serialize;
use std::borrow::Cow;

fn found_redirect<L>(location: L) -> anyhow::Result<Response<Body>>
where
    L: AsRef<[u8]> + 'static,
{
    Response::builder()
        .header(
            axum::http::header::LOCATION,
            HeaderValue::from_maybe_shared(location).context("invalid Location header value")?,
        )
        .status(StatusCode::FOUND)
        .body(Body::empty())
        .context("invalid Location header value")
}

fn redirect_error(
    redirect_uri: Cow<'_, url::Url>,
    error: &str,
    error_description: Option<&str>,
    state: Option<&str>,
) -> anyhow::Result<Response<Body>> {
    let mut redirect_uri = redirect_uri.into_owned();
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
    found_redirect(String::from(redirect_uri))
}

fn token_error(status: StatusCode, error: &str, error_description: &str) -> Response<Body> {
    #[derive(Debug, Serialize)]
    struct ErrorBody<'e> {
        error: &'e str,
        error_description: &'e str,
    }

    let mut response = (
        status,
        Json(ErrorBody {
            error,
            error_description,
        }),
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

#[derive(Debug, Deserialize)]
pub struct CloudflareResponse<T> {
    errors: Vec<CloudflareMessage>,
    messages: Vec<CloudflareMessage>,
    // success: bool,
    result: T,
}

#[derive(Debug, Deserialize)]
pub struct CloudflareMessage {
    code: u64,
    // message: String,
    // documentation_url: Option<String>,
    // source?: { pointer?: string },
}
