//! login independent of OIDC (but can share sessions)

mod register;
mod sign_in;

use crate::AppState;
use crate::endpoints::SameOrigin;
use crate::endpoints::callback::goog::goog_authorize_url;
use crate::endpoints::cookie::GoogState;
use crate::endpoints::cookie::SessionCookie;
use crate::endpoints::cookie::UuidInCookie;
use crate::endpoints::response::found_redirect;
use crate::endpoints::response::message;
use anyhow::Context as _;
use axum::Router;
use axum::extract::State;
use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::http::header::CACHE_CONTROL;
use axum::response::IntoResponse as _;
use axum::response::Response;
use axum::routing::get;
use axum::routing::post;
use axum_extra::extract::PrivateCookieJar;

#[axum_macros::debug_handler]
async fn get_session(State(state): State<AppState>, sess: UuidInCookie<SessionCookie>) -> Response {
    #[derive(serde::Serialize)]
    struct SessionInfo {
        name: Box<str>,
        email: Box<str>,
    }

    if let Some(sess_id) = sess.value
        && let Ok(mut db) = state.db_pool.get().await
        && let Ok(Some(session)) = crate::model::Session::get(&mut db, sess_id).await
    {
        let mut response = axum::Json(SessionInfo {
            name: session.name,
            email: session.email,
        })
        .into_response();
        response.headers_mut().insert(
            CACHE_CONTROL,
            const { HeaderValue::from_static("no-store") },
        );
        return response;
    }

    message(StatusCode::UNAUTHORIZED, "not signed in")
}

#[axum_macros::debug_handler]
async fn signin_goog(
    State(state): State<AppState>,
    _: SameOrigin,
    mut cookies: PrivateCookieJar,
) -> crate::Result<Response> {
    let state_id = uuid::Uuid::new_v4();
    let url = goog_authorize_url(&state, state_id, None);
    let mut db = state.db_pool.get().await.context("db down?")?;
    crate::model::insert_standalone_goog_state(
        &mut db,
        state_id,
        None,
        state.backing_oauth_state_ttl,
    )
    .await?;
    drop(db);

    cookies = cookies.add(UuidInCookie::<GoogState>::make(&state, state_id));
    let mut response = found_redirect(String::from(url), Some(cookies));
    *response.status_mut() = StatusCode::SEE_OTHER;

    Ok(response)
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/session", get(get_session))
        .route("/sign-in/goog", post(signin_goog))
        .route("/sign-in/email", post(sign_in::post_email))
        .route("/register", post(register::post))
}
