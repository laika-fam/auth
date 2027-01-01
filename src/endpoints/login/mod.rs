use crate::AppState;
use axum::Router;

mod choice;

// TODO: this is weird
// TODO: ratelimit in WAF
pub(crate) fn router() -> Router<AppState> {
    Router::new().nest("/choice", choice::router())
}
