//! login independent of OIDC (but can share sessions)

mod register;
pub mod email;

use crate::AppState;
use crate::endpoints::callback::goog::goog_authorize_url;
use crate::endpoints::callback::goog::standalone_goog_cookie;
use crate::endpoints::found_redirect;
use crate::endpoints::message;
use crate::endpoints::session_cookie_name;
use crate::endpoints::{SameOrigin, secure_cookies};
use crate::model::SimpleUuidBuf;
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
use std::borrow::Cow;
use std::sync::Arc;

fn email_id_cookie_name(state: &AppState) -> &'static str {
    if secure_cookies(state) {
        "__Host-email_id"
    } else {
        "email_id"
    }
}

#[axum_macros::debug_handler]
async fn get_session(State(state): State<AppState>, cookies: PrivateCookieJar) -> Response {
    #[derive(serde::Serialize)]
    struct SessionInfo {
        name: Arc<str>,
        email: Arc<str>,
    }

    if let Some(sess_id) = cookies
        .get(session_cookie_name(&state))
        .and_then(|c| c.value().parse::<uuid::Uuid>().ok())
        && let Some(session) = state.sessions.get(&sess_id).await
    {
        let mut response = axum::Json(SessionInfo {
            name: session.name.clone(),
            email: session.email.clone(),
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
    state.standalone_goog_states.insert(state_id, None).await;

    cookies = cookies.add(standalone_goog_cookie(
        &state,
        Cow::Owned(SimpleUuidBuf::from(state_id).as_ref().to_owned()),
    ));
    let mut response = found_redirect(String::from(url), Some(cookies));
    *response.status_mut() = StatusCode::SEE_OTHER;

    Ok(response)
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/session", get(get_session))
        .route("/sign-in/goog", post(signin_goog))
        .route("/register", post(register::post))
        .nest("/email", email::router())
}
