pub(crate) mod account;
pub(crate) mod authorize;
pub(crate) mod callback;
pub(crate) mod jwks;
pub(crate) mod login;
pub(crate) mod logout;
pub(crate) mod openid_config;
pub(crate) mod token;
pub(crate) mod userinfo;

use crate::AppState;
use axum::Json;
use axum::body::Body;
use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::response::AppendHeaders;
use axum::response::IntoResponse as _;
use axum::response::Response;
use axum_extra::extract::PrivateCookieJar;
use axum_extra::extract::cookie::Cookie;
use axum_extra::extract::cookie::SameSite;
use serde::Deserialize;
use serde::Serialize;
use std::borrow::Cow;

fn secure_cookies(state: &AppState) -> bool {
    state.issuer.scheme() == "https"
}

fn session_cookie_name(state: &AppState) -> &'static str {
    if secure_cookies(state) {
        "__Host-sess"
    } else {
        "sess"
    }
}

fn session_cookie(state: &AppState, value: Cow<'static, str>) -> Cookie<'static> {
    let mut cookie = Cookie::new(session_cookie_name(state), value);
    cookie.set_http_only(true);
    cookie.set_path("/");

    if secure_cookies(state) {
        cookie.set_secure(true);
        cookie.set_same_site(SameSite::None);
    } else {
        cookie.set_same_site(SameSite::Lax);
    }
    cookie
}

fn found_redirect<L>(location: L, cookies: Option<PrivateCookieJar>) -> Response<Body>
where
    L: AsRef<[u8]> + 'static,
{
    #[expect(
        clippy::expect_used,
        reason = "too complicated to make this fallible and this is a skill issue anyway"
    )]
    (
        StatusCode::FOUND,
        AppendHeaders([(
            axum::http::header::LOCATION,
            HeaderValue::from_maybe_shared(location).expect("invalid Location header value"),
        )]),
        cookies,
        Body::empty(),
    )
        .into_response()
}

fn redirect_error(
    redirect_uri: Cow<'_, url::Url>,
    error: &str,
    error_description: Option<&str>,
    state: Option<&str>,
    cookies: PrivateCookieJar,
) -> Response<Body> {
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
    found_redirect(String::from(redirect_uri), Some(cookies))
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
