pub(crate) mod account;
pub(crate) mod authorize;
pub(crate) mod callback;
pub(crate) mod jwks;
pub(crate) mod login;
pub(crate) mod logout;
pub(crate) mod openid_config;
pub(crate) mod token;
pub(crate) mod userinfo;
pub mod email;

use crate::AppState;
use axum::extract::FromRequestParts;
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::http::header;
use axum::http::request::Parts;
use axum::response::IntoResponse as _;
use axum::response::Response;
use serde::Deserialize;

mod cookie {
    use crate::AppState;
    use crate::model::SimpleUuidBuf;
    use axum_extra::extract::PrivateCookieJar;
    use axum_extra::extract::cookie::Cookie;
    use axum_extra::extract::cookie::SameSite;
    use std::borrow::Cow;

    pub fn secure_cookies(state: &AppState) -> bool {
        state.issuer.scheme() == "https"
    }

    pub fn session_cookie_name(state: &AppState) -> &'static str {
        if secure_cookies(state) {
            "__Host-sess"
        } else {
            "sess"
        }
    }

    pub fn session_cookie(state: &AppState, value: Cow<'static, str>) -> Cookie<'static> {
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

    fn browser_id_cookie_name(state: &AppState) -> &'static str {
        if secure_cookies(state) {
            "__Host-browser_id"
        } else {
            "browser_id"
        }
    }

    // le CSRF is bad
    pub fn make_browser_id_cookie(state: &AppState, browser_id: uuid::Uuid) -> Cookie<'static> {
        let mut cookie = Cookie::new(
            browser_id_cookie_name(state),
            SimpleUuidBuf::from(browser_id).as_ref().to_owned(),
        );
        cookie.set_http_only(true);
        cookie.set_path("/");
        // so cookie comes back from goog
        cookie.set_same_site(SameSite::Lax);
        if secure_cookies(state) {
            cookie.set_secure(true);
        }
        cookie.set_max_age(time::Duration::seconds(
            state.backing_oauth_state_ttl.as_secs().cast_signed(),
        ));
        cookie
    }

    pub fn read_browser_id_cookie(
        state: &AppState,
        cookies: &PrivateCookieJar,
    ) -> Option<uuid::Uuid> {
        cookies
            .get(browser_id_cookie_name(state))?
            .value()
            .parse()
            .ok()
    }

    pub fn email_id_cookie_name(state: &AppState) -> &'static str {
        if secure_cookies(state) {
            "__Host-email_id"
        } else {
            "email_id"
        }
    }
}

mod response {
    use axum::Json;
    use axum::body::Body;
    use axum::http::HeaderValue;
    use axum::http::StatusCode;
    use axum::http::header;
    use axum::response::AppendHeaders;
    use axum::response::IntoResponse as _;
    use axum::response::Response;
    use axum_extra::extract::PrivateCookieJar;
    use serde::Serialize;
    use std::borrow::Cow;

    pub fn found_redirect<L>(location: L, cookies: Option<PrivateCookieJar>) -> Response<Body>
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
                header::LOCATION,
                HeaderValue::from_maybe_shared(location).expect("invalid Location header value"),
            )]),
            cookies,
            Body::empty(),
        )
            .into_response()
    }

    pub fn redirect_error(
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

    pub fn token_error(status: StatusCode, error: &str, error_description: &str) -> Response<Body> {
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
            header::CACHE_CONTROL,
            const { HeaderValue::from_static("no-store") },
        );
        response.headers_mut().insert(
            header::PRAGMA,
            const { HeaderValue::from_static("no-cache") },
        );
        response
    }

    pub fn message(status: StatusCode, message: &str) -> Response {
        let mut response =
            (status, Json(serde_json::json!({ "message": message }))).into_response();
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            const { HeaderValue::from_static("no-store") },
        );
        response
    }

    pub fn oauth_state_rejected() -> Response {
        message(
            StatusCode::BAD_REQUEST,
            "this can't be done from inside an oauth flow",
        )
    }
}

fn same_origin(headers: &HeaderMap, issuer: &url::Url) -> bool {
    // for astro dev reverse proxy
    if let Some(site) = headers.get("sec-fetch-site") {
        return site == "same-origin";
    }
    let Some(origin) = headers.get(header::ORIGIN).and_then(|o| o.to_str().ok()) else {
        return false;
    };
    issuer.origin().ascii_serialization() == origin
}

fn has_oauth_state(query: Option<&str>) -> bool {
    query.is_some_and(|q| url::form_urlencoded::parse(q.as_bytes()).any(|(k, _)| k == "state"))
}

pub(crate) struct SameOrigin;

impl FromRequestParts<AppState> for SameOrigin {
    type Rejection = Response;

    fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> impl Future<Output = core::result::Result<Self, Response>> {
        core::future::ready(if !same_origin(&parts.headers, &state.issuer) {
            Err(response::message(StatusCode::FORBIDDEN, "csrf"))
        } else if has_oauth_state(parts.uri.query()) {
            Err(response::oauth_state_rejected())
        } else {
            Ok(Self)
        })
    }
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

pub(crate) type Result<T> = core::result::Result<T, AnyhowBridge>;

#[derive(Debug)]
pub(crate) struct AnyhowBridge(anyhow::Error, StatusCode);

impl core::fmt::Display for AnyhowBridge {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

impl<T> From<T> for AnyhowBridge
where
    T: Into<anyhow::Error>,
{
    #[inline]
    fn from(value: T) -> Self {
        Self(value.into(), StatusCode::INTERNAL_SERVER_ERROR)
    }
}

impl axum::response::IntoResponse for AnyhowBridge {
    #[inline]
    fn into_response(self) -> Response {
        response::message(self.1, &self.0.to_string())
    }
}

trait WithStatusCode<T>
where
    T: Sized,
{
    fn with_status_code(self, status_code: StatusCode) -> Result<T>;
}

impl<T> WithStatusCode<T> for anyhow::Result<T> {
    fn with_status_code(self, status_code: StatusCode) -> Result<T> {
        self.map_err(|e| AnyhowBridge(e, status_code))
    }
}
