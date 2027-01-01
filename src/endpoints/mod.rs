pub(crate) mod account;
pub(crate) mod authorize;
pub(crate) mod callback;
pub(crate) mod email;
pub(crate) mod jwks;
pub(crate) mod login;
pub(crate) mod logout;
pub(crate) mod openid_config;
pub(crate) mod token;
pub(crate) mod userinfo;

use crate::AppState;
use axum::extract::FromRequestParts;
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::http::header;
use axum::http::request::Parts;
use axum::response::Response;
use serde::Deserialize;

mod cookie {
    use crate::AppState;
    use crate::model::SimpleUuidBuf;
    use axum::extract::FromRef;
    use axum::extract::FromRequestParts;
    use axum::http::request::Parts;
    use axum_extra::extract::PrivateCookieJar;
    use axum_extra::extract::cookie::Cookie;
    use axum_extra::extract::cookie::SameSite;
    use core::marker::PhantomData;
    use std::borrow::Cow;

    pub(crate) trait AppCookie {
        const NAME_HTTP: &'static str;
        const NAME_HTTPS: &'static str;
        const SAME_SITE_HTTPS: SameSite;
        const SAME_SITE_HTTP: SameSite;
        /// https always uses /
        const PATH_HTTP: &'static str;
    }

    fn secure_cookies(state: &AppState) -> bool {
        state.issuer.scheme() == "https"
    }

    fn cookie_name<C>(state: &AppState) -> &'static str
    where
        C: AppCookie,
    {
        if secure_cookies(state) {
            C::NAME_HTTPS
        } else {
            C::NAME_HTTP
        }
    }

    fn make_base<C>(state: &AppState, value: Cow<'static, str>) -> Cookie<'static>
    where
        C: AppCookie,
    {
        let mut cookie = Cookie::new(cookie_name::<C>(state), value);
        cookie.set_http_only(true);
        if secure_cookies(state) {
            cookie.set_path("/");
            cookie.set_secure(true);
            cookie.set_same_site(C::SAME_SITE_HTTPS);
        } else {
            cookie.set_path(C::PATH_HTTP);
            cookie.set_same_site(C::SAME_SITE_HTTP);
        }
        cookie
    }

    pub(crate) struct SessionCookie;

    impl AppCookie for SessionCookie {
        const NAME_HTTP: &'static str = "sess";
        const NAME_HTTPS: &'static str = "__Host-sess";
        const SAME_SITE_HTTPS: SameSite = SameSite::None;
        const SAME_SITE_HTTP: SameSite = SameSite::Lax;
        const PATH_HTTP: &'static str = "/";
    }

    pub(crate) struct BrowserId;

    impl AppCookie for BrowserId {
        const NAME_HTTP: &'static str = "browser_id";
        const NAME_HTTPS: &'static str = "__Host-browser_id";
        // so cookie comes back from goog
        const SAME_SITE_HTTPS: SameSite = SameSite::Lax;
        const SAME_SITE_HTTP: SameSite = SameSite::Lax;
        const PATH_HTTP: &'static str = "/";
    }

    impl BrowserId {
        pub(crate) fn get_or_create(
            state: &AppState,
            mut cookies: PrivateCookieJar,
        ) -> (uuid::Uuid, PrivateCookieJar) {
            match UuidInCookie::<Self>::from_jar(state, &cookies).value {
                None => {
                    let new_id = uuid::Uuid::new_v4();
                    cookies = cookies.add(UuidInCookie::<Self>::make(state, new_id));
                    (new_id, cookies)
                }
                Some(id) => (id, cookies),
            }
        }
    }

    pub(crate) struct PendingEmailId;

    impl AppCookie for PendingEmailId {
        const NAME_HTTP: &'static str = "email_id";
        const NAME_HTTPS: &'static str = "__Host-email_id";
        const SAME_SITE_HTTPS: SameSite = SameSite::Lax;
        const SAME_SITE_HTTP: SameSite = SameSite::Lax;
        const PATH_HTTP: &'static str = "/";
    }

    /// Pending OIDC authorization id for this browser.
    /// `/email/*` rejects a `state` query parameter, so OTP continuation reads this cookie.
    pub(crate) struct PendingOauth;

    impl AppCookie for PendingOauth {
        const NAME_HTTP: &'static str = "pending_oauth";
        const NAME_HTTPS: &'static str = "__Host-pending_oauth";
        const SAME_SITE_HTTPS: SameSite = SameSite::Lax;
        const SAME_SITE_HTTP: SameSite = SameSite::Lax;
        const PATH_HTTP: &'static str = "/";
    }

    /// OAuth state for standalone Google sign-in (not OIDC authorize).
    pub(crate) struct GoogState;

    impl AppCookie for GoogState {
        const NAME_HTTP: &'static str = "goog_state";
        const NAME_HTTPS: &'static str = "__Host-goog_state";
        const SAME_SITE_HTTPS: SameSite = SameSite::Lax;
        const SAME_SITE_HTTP: SameSite = SameSite::Lax;
        const PATH_HTTP: &'static str = "/oauth/cb/goog";
    }

    impl GoogState {
        /// Removes the cookie when its value matches `query_state`; returns whether it matched.
        pub(crate) fn take_if_matches(
            state: &AppState,
            mut cookies: PrivateCookieJar,
            query_state: uuid::Uuid,
        ) -> (bool, PrivateCookieJar) {
            let valid = read_uuid::<Self>(state, &cookies).is_some_and(|id| id == query_state);
            if valid {
                cookies = cookies.remove(make_base::<Self>(state, Cow::Borrowed("")));
            }
            (valid, cookies)
        }
    }

    fn read_uuid<C>(state: &AppState, jar: &PrivateCookieJar) -> Option<uuid::Uuid>
    where
        C: AppCookie,
    {
        jar.get(cookie_name::<C>(state))?.value().parse().ok()
    }

    #[expect(clippy::partial_pub_fields, reason = "yeah man")]
    pub(crate) struct UuidInCookie<C: AppCookie> {
        pub value: Option<uuid::Uuid>,
        _marker: PhantomData<C>,
    }

    impl<C: AppCookie> UuidInCookie<C> {
        pub(crate) fn from_jar(state: &AppState, jar: &PrivateCookieJar) -> Self {
            Self {
                value: read_uuid::<C>(state, jar),
                _marker: PhantomData,
            }
        }

        pub(crate) fn make(state: &AppState, id: uuid::Uuid) -> Cookie<'static> {
            make_base::<C>(
                state,
                Cow::Owned(SimpleUuidBuf::from(id).as_ref().to_owned()),
            )
        }

        pub(crate) fn remove(state: &AppState) -> Cookie<'static> {
            make_base::<C>(state, Cow::Borrowed(""))
        }
    }

    impl<S, C> FromRequestParts<S> for UuidInCookie<C>
    where
        S: Send + Sync,
        AppState: FromRef<S>,
        axum_extra::extract::cookie::Key: FromRef<S>,
        C: AppCookie,
    {
        type Rejection = core::convert::Infallible;

        async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
            let jar = PrivateCookieJar::from_request_parts(parts, state)
                .await
                .unwrap_or_else(|_| unreachable!("PrivateCookieJar extraction is infallible"));
            let app_state = AppState::from_ref(state);
            Ok(Self::from_jar(&app_state, &jar))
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
