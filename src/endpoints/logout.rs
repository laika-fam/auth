use crate::AppState;
use crate::endpoints::SameOrigin;
use crate::endpoints::cookie::SessionCookie;
use crate::endpoints::cookie::UuidInCookie;
use crate::model::Session;
use axum::extract::State;
use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::response::AppendHeaders;
use axum::response::IntoResponse;
use axum_extra::extract::PrivateCookieJar;

#[axum_macros::debug_handler]
pub(crate) async fn post(
    State(state): State<AppState>,
    _: SameOrigin,
    sess: UuidInCookie<SessionCookie>,
    mut cookies: PrivateCookieJar,
) -> impl IntoResponse {
    if let Some(sess_id) = sess.value
        && let Ok(mut db) = state.db_pool.get().await
    {
        let _ = Session::delete(&mut db, sess_id).await;
    }

    cookies = cookies.remove(UuidInCookie::<SessionCookie>::remove(&state));
    (
        StatusCode::NO_CONTENT,
        AppendHeaders([(
            axum::http::header::CACHE_CONTROL,
            const { HeaderValue::from_static("no-store") },
        )]),
        cookies,
    )
}
