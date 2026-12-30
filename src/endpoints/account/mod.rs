//! login independent of OIDC (but can share sessions)

mod register;

use std::borrow::Cow;
use crate::AppState;
use crate::endpoints::callback::goog::goog_authorize_url;
use crate::endpoints::callback::goog::standalone_goog_cookie;
use crate::endpoints::found_redirect;
use crate::endpoints::session_cookie_name;
use crate::model::SimpleUuidBuf;
use axum::Router;
use axum::extract::FromRequestParts;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::http::header::CACHE_CONTROL;
use axum::http::header::ORIGIN;
use axum::http::request::Parts;
use axum::response::IntoResponse as _;
use axum::response::Response;
use axum::routing::get;
use axum::routing::post;
use axum_extra::extract::PrivateCookieJar;
use std::sync::Arc;

fn message(status: StatusCode, message: &str) -> Response {
    let mut response = (
        status,
        axum::Json(serde_json::json!({ "message": message })),
    )
        .into_response();
    response.headers_mut().insert(
        CACHE_CONTROL,
        const { HeaderValue::from_static("no-store") },
    );
    response
}

fn same_origin(headers: &HeaderMap, issuer: &url::Url) -> bool {
    // for astro dev reverse proxy
    if let Some(site) = headers.get("sec-fetch-site") {
        return site == "same-origin";
    }
    let Some(origin) = headers.get(ORIGIN).and_then(|o| o.to_str().ok()) else {
        return false;
    };
    issuer.origin().ascii_serialization() == origin
}

pub(crate) struct SameOrigin;

impl FromRequestParts<AppState> for SameOrigin {
    type Rejection = Response;

    fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> impl Future<Output = Result<Self, Response>> {
        core::future::ready(if !same_origin(&parts.headers, &state.issuer) {
            Err(message(StatusCode::FORBIDDEN, "csrf"))
        } else if has_oauth_state(parts.uri.query()) {
            Err(oauth_state_rejected())
        } else {
            Ok(Self)
        })
    }
}

fn has_oauth_state(query: Option<&str>) -> bool {
    query.is_some_and(|q| url::form_urlencoded::parse(q.as_bytes()).any(|(k, _)| k == "state"))
}

fn oauth_state_rejected() -> Response {
    message(
        StatusCode::BAD_REQUEST,
        "this can't be done from inside an oauth flow",
    )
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
    _same_origin: SameOrigin,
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
}
