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
        let Some(backing_state) = state.backing_oauth_states.get(&form.state).await else {
            return Ok((StatusCode::BAD_REQUEST, "i don't recognize that state").into_response());
        };

        Ok(found_redirect(goog_authorize_url(
            &state,
            &backing_state.scope,
            form.state,
        )?)?
        .into_response())
    }
}

// only signing into an existing account lives here; registration is under /account
pub(crate) fn router() -> Router<AppState> {
    Router::new().route("/goog", post(goog::post))
}
