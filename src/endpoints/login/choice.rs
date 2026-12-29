use crate::AppState;
use axum::Router;
use axum::routing::post;

mod goog {
    use crate::AppState;
    use crate::endpoints::callback::goog::goog_authorize_url;
    use crate::endpoints::found_redirect;
    use axum::Form;
    use axum::extract::State;
    use axum::response::IntoResponse as _;
    use axum::response::Response;
    use reqwest::StatusCode;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    pub(super) struct GoogForm {
        state: uuid::Uuid,
    }

    #[axum_macros::debug_handler]
    pub(super) async fn post(
        State(state): State<AppState>,
        Form(form): Form<GoogForm>,
    ) -> crate::Result<Response> {
        if let Some(backing_state) = state.backing_oauth_states.get(&form.state).await
            // a re-consent round trip can't be restarted from here
            && backing_state.goog_consent_for.is_none()
        {
            return Ok(found_redirect(String::from(goog_authorize_url(
                &state, form.state, None,
            )?))?
            .into_response());
        }
        Ok((StatusCode::BAD_REQUEST, "i don't recognize that state").into_response())
    }
}

pub(crate) fn router() -> Router<AppState> {
    Router::new().route("/goog", post(goog::post))
}
