use crate::AppState;
use crate::model::SESSION_COOKIE_NAME;
use anyhow::Context as _;
use axum::extract::OriginalUri;
use axum::extract::State;
use axum::http::HeaderValue;
use axum::http::Response;
use axum::http::StatusCode;
use axum::http::uri::Scheme;
use axum::response::IntoResponse as _;
use tower_cookies::Cookie;
use tower_cookies::cookie::SameSite;

fn cleared_session_cookie(uri: &axum::http::Uri) -> crate::Result<Cookie<'static>> {
    let mut cookie = Cookie::new(SESSION_COOKIE_NAME, "");
    cookie.set_http_only(true);
    cookie.set_path("/");

    if uri.scheme() == Some(&Scheme::HTTPS) {
        cookie.set_domain(
            uri.host()
                .context("there should be a host part of the request URI")?
                .to_owned(),
        );
        cookie.set_secure(true);
        cookie.set_same_site(SameSite::None);
    } else {
        cookie.set_same_site(SameSite::Lax);
    }

    Ok(cookie)
}

pub(crate) async fn invalidate_session(
    state: AppState,
    cookies: tower_cookies::Cookies,
    uri: axum::http::Uri,
) -> crate::Result<Response<axum::body::Body>> {
    if let Some(cookie) = cookies.get(SESSION_COOKIE_NAME)
        && let Ok(sess_id) = cookie.value().parse::<uuid::Uuid>()
    {
        state.sessions.invalidate(&sess_id).await;
    }

    cookies.remove(cleared_session_cookie(&uri)?);

    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        const { HeaderValue::from_static("no-store") },
    );
    Ok(response)
}

#[axum_macros::debug_handler]
pub(crate) async fn get(
    State(state): State<AppState>,
    cookies: tower_cookies::Cookies,
    OriginalUri(uri): OriginalUri,
) -> crate::Result<Response<axum::body::Body>> {
    invalidate_session(state, cookies, uri).await
}

#[axum_macros::debug_handler]
pub(crate) async fn post(
    State(state): State<AppState>,
    cookies: tower_cookies::Cookies,
    OriginalUri(uri): OriginalUri,
) -> crate::Result<Response<axum::body::Body>> {
    invalidate_session(state, cookies, uri).await
}
