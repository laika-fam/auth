use crate::AppState;
use axum::Router;
use axum::routing::post;

mod goog {
    use crate::AppState;
    use crate::endpoints::callback::goog::goog_authorize_url;
    use crate::endpoints::cookie::BrowserId;
    use crate::endpoints::cookie::UuidInCookie;
    use crate::endpoints::response::found_redirect;
    use crate::endpoints::same_origin;
    use axum::Form;
    use axum::extract::State;
    use axum::http::HeaderMap;
    use axum::response::IntoResponse as _;
    use axum::response::Response;
    use axum_extra::extract::PrivateCookieJar;
    use reqwest::StatusCode;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    pub(super) struct GoogForm {
        state: uuid::Uuid,
    }

    #[axum_macros::debug_handler]
    pub(super) async fn post(
        State(state): State<AppState>,
        headers: HeaderMap,
        cookies: PrivateCookieJar,
        Form(form): Form<GoogForm>,
    ) -> Response {
        if !same_origin(&headers, &state.issuer) {
            return (StatusCode::FORBIDDEN, "csrf").into_response();
        }
        if let Some(backing_state) = state.backing_oauth_states.get(&form.state).await
            && backing_state.reconsent_for.is_none()
            && UuidInCookie::<BrowserId>::from_jar(&state, &cookies).value
                == Some(backing_state.browser_id)
        {
            return found_redirect(
                String::from(goog_authorize_url(&state, form.state, None)),
                Some(cookies),
            );
        }
        (StatusCode::BAD_REQUEST, "i don't recognize that state").into_response()
    }
}

mod email {
    use axum::response::IntoResponse;

    pub(super) async fn post() -> crate::Result<impl IntoResponse> {
        let _ = core::future::ready(());
        Ok("todo")
    }
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/goog", post(goog::post))
        .route("/email", post(email::post))
}
