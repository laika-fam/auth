use crate::AppState;
use crate::endpoints::account::SameOrigin;
use crate::model::SESSION_COOKIE_NAME;
use anyhow::Context as _;
use axum::extract::OriginalUri;
use axum::extract::State;
use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::http::uri::Scheme;
use axum::response::AppendHeaders;
use axum::response::IntoResponse as _;
use axum::response::IntoResponse;
use axum_extra::extract::PrivateCookieJar;
use axum_extra::extract::cookie::Cookie;
use axum_extra::extract::cookie::SameSite;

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

#[axum_macros::debug_handler]
pub(crate) async fn post(
    State(state): State<AppState>,
    _same_origin: SameOrigin,
    mut cookies: PrivateCookieJar,
    OriginalUri(uri): OriginalUri,
) -> crate::Result<impl IntoResponse> {
    if let Some(cookie) = cookies.get(SESSION_COOKIE_NAME)
        && let Ok(sess_id) = cookie.value().parse::<uuid::Uuid>()
    {
        state.sessions.invalidate(&sess_id).await;
    }

    cookies = cookies.remove(cleared_session_cookie(&uri)?);
    Ok((
        StatusCode::NO_CONTENT,
        AppendHeaders([(
            axum::http::header::CACHE_CONTROL,
            const { HeaderValue::from_static("no-store") },
        )]),
        cookies,
    ))
}
