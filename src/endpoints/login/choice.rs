use crate::AppState;
use axum::Router;
use axum::routing::get;

mod goog {
    use crate::AppState;
    use crate::endpoints::callback::goog::redirect_url_from_goog;
    use crate::endpoints::found_redirect;
    use anyhow::Context as _;
    use axum::extract::Query;
    use axum::extract::State;
    use axum::response::IntoResponse as _;
    use axum::response::Response;
    use reqwest::StatusCode;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    pub(super) struct GoogQuery {
        state: uuid::Uuid,
    }

    #[axum_macros::debug_handler]
    pub(super) async fn get(
        State(state): State<AppState>,
        Query(query): Query<GoogQuery>,
    ) -> crate::Result<Response> {
        let Some(backing_state) = state.backing_oauth_states.get(&query.state).await else {
            return Ok((StatusCode::BAD_REQUEST, "i don't recognize that state").into_response());
        };

        let mut url = url::Url::parse("https://accounts.google.com/o/oauth2/v2/auth")
            .context("parse base goog oauth url")?;
        {
            let mut query_pairs = url.query_pairs_mut();
            query_pairs.append_pair("client_id", &state.google_client_id);
            query_pairs.append_pair("redirect_uri", &redirect_url_from_goog(&state));
            query_pairs.append_pair("response_type", "code");
            query_pairs.append_pair("scope", &backing_state.scope);
            query_pairs.append_pair("access_type", "offline");
            query_pairs.append_pair("state", &query.state.simple().to_string());
            query_pairs.append_pair("prompt", "consent");
            query_pairs.append_pair("hl", "en-GB");
        }

        Ok(found_redirect(String::from(url))?.into_response())
    }
}

pub(crate) fn router() -> Router<AppState> {
    Router::new().route("/goog", get(goog::get))
}
