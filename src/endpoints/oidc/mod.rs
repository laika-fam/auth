use crate::AppState;
use axum::Router;
use axum::routing::get;
use axum::routing::post;

pub(crate) mod authorize;
pub(crate) mod jwks;
pub(crate) mod token;
pub(crate) mod userinfo;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/jwks.json", get(jwks::get))
        .route("/authorize", get(authorize::get))
        .route("/token", post(token::post))
        .route("/userinfo", get(userinfo::get))
}
