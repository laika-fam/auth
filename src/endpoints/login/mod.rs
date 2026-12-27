use crate::AppState;
use axum::Router;

mod choice;

// TODO: add routes
pub(crate) fn router() -> Router<AppState> {
    Router::new().nest("/choice", choice::router())
}
