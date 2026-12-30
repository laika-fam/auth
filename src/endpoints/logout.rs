use crate::AppState;
use crate::endpoints::account::SameOrigin;
use crate::endpoints::session_cookie;
use crate::endpoints::session_cookie_name;
use axum::extract::State;
use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::response::AppendHeaders;
use axum::response::IntoResponse;
use axum_extra::extract::PrivateCookieJar;
use std::borrow::Cow;

#[axum_macros::debug_handler]
pub(crate) async fn post(
    State(state): State<AppState>,
    _same_origin: SameOrigin,
    mut cookies: PrivateCookieJar,
) -> impl IntoResponse {
    if let Some(cookie) = cookies.get(session_cookie_name(&state))
        && let Ok(sess_id) = cookie.value().parse::<uuid::Uuid>()
    {
        state.sessions.invalidate(&sess_id).await;
    }

    cookies = cookies.remove(session_cookie(&state, Cow::Borrowed("")));
    (
        StatusCode::NO_CONTENT,
        AppendHeaders([(
            axum::http::header::CACHE_CONTROL,
            const { HeaderValue::from_static("no-store") },
        )]),
        cookies,
    )
}
