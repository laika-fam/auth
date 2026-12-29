//! endpoints for the pages outside the oauth flow

mod register;

use crate::AppState;
use crate::endpoints::callback::goog::STANDALONE_SCOPE;
use crate::endpoints::callback::goog::goog_authorize_url;
use crate::endpoints::callback::goog::standalone_goog_cookie;
use crate::endpoints::found_redirect;
use crate::endpoints::logout::invalidate_session;
use crate::model::SESSION_COOKIE_NAME;
use crate::model::SimpleUuidBuf;
use axum::Router;
use axum::extract::FromRequestParts;
use axum::extract::OriginalUri;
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
use std::sync::Arc;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/session", get(get_session))
        .route("/goog", post(post_goog))
        .route("/register", post(register::post))
        .route("/signout", post(post_signout))
}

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

/// `sess` can be SameSite=None, so state-changing requests must come from our own pages.
/// `Sec-Fetch-Site` also covers the astro dev server, which proxies from another port.
fn same_origin(headers: &HeaderMap, issuer: &str) -> bool {
    if let Some(site) = headers.get("sec-fetch-site") {
        return site == "same-origin";
    }
    let Some(origin) = headers.get(ORIGIN).and_then(|o| o.to_str().ok()) else {
        return false;
    };
    url::Url::parse(issuer).is_ok_and(|issuer| issuer.origin().ascii_serialization() == origin)
}

/// csrf guard; every post in this router takes it
struct SameOrigin;

impl FromRequestParts<AppState> for SameOrigin {
    type Rejection = Response;

    fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> impl Future<Output = Result<Self, Response>> {
        core::future::ready(if !same_origin(&parts.headers, &state.issuer) {
            Err(message(
                StatusCode::FORBIDDEN,
                "cross-site request rejected",
            ))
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
async fn get_session(State(state): State<AppState>, cookies: tower_cookies::Cookies) -> Response {
    #[derive(serde::Serialize)]
    struct SessionInfo {
        name: Arc<str>,
        email: Arc<str>,
    }

    if let Some(sess_id) = cookies
        .get(SESSION_COOKIE_NAME)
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
async fn post_goog(
    State(state): State<AppState>,
    _same_origin: SameOrigin,
    cookies: tower_cookies::Cookies,
) -> crate::Result<Response> {
    let state_id = uuid::Uuid::new_v4();
    let url = goog_authorize_url(&state, STANDALONE_SCOPE, state_id)?;
    state.standalone_goog_states.insert(state_id, ()).await;
    cookies.add(standalone_goog_cookie(
        &state,
        SimpleUuidBuf::from(state_id).as_ref().to_owned(),
    ));
    let mut response = found_redirect(url)?;
    *response.status_mut() = StatusCode::SEE_OTHER;
    Ok(response)
}

#[axum_macros::debug_handler]
async fn post_signout(
    State(state): State<AppState>,
    _same_origin: SameOrigin,
    cookies: tower_cookies::Cookies,
    OriginalUri(uri): OriginalUri,
) -> crate::Result<Response> {
    invalidate_session(state, cookies, uri).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(k, v)| {
                (
                    axum::http::HeaderName::from_static(k),
                    HeaderValue::from_static(v),
                )
            })
            .collect()
    }

    const ISSUER: &str = "https://auth.example.com";

    #[test]
    fn csrf_guard() {
        let ok = |pairs: &[(&'static str, &'static str)]| same_origin(&headers(pairs), ISSUER);
        assert!(ok(&[("origin", ISSUER)]), "issuer origin");
        assert!(
            ok(&[("sec-fetch-site", "same-origin")]),
            "same-origin fetch"
        );
        assert!(!ok(&[]), "no provenance");
        assert!(!ok(&[("origin", "null")]), "opaque origin");
        assert!(
            !ok(&[("origin", "https://paste.example.com")]),
            "sibling origin"
        );
        assert!(
            !ok(&[("origin", ISSUER), ("sec-fetch-site", "same-site")]),
            "fetch metadata wins"
        );
    }

    #[test]
    fn oauth_state_in_query() {
        assert!(has_oauth_state(Some("a=1&state=abc")), "state present");
        assert!(!has_oauth_state(Some("a=1")), "state absent");
        assert!(!has_oauth_state(None), "no query");
    }
}
