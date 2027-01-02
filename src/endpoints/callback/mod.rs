//! callback from downstream oauth providers

pub(super) mod goog;

use crate::AppState;
use crate::db::schema::group_whitelist;
use crate::endpoints::oidc;
use anyhow::Context as _;
use axum::Router;
use axum::routing::get;
use diesel::ExpressionMethods as _;
use diesel::QueryDsl as _;
use diesel_async::AsyncPgConnection;
use diesel_async::RunQueryDsl as _;

pub(crate) async fn standalone_email_allowed(
    db: &mut AsyncPgConnection,
    email: &str,
) -> anyhow::Result<bool> {
    let groups = group_whitelist::table
        .select(group_whitelist::group_)
        .filter(group_whitelist::email.eq(email))
        .load::<String>(db)
        .await
        .context("check whitelist")?;

    Ok(oidc::any_client_allows(&groups))
}

pub(crate) fn router() -> Router<AppState> {
    Router::new().route("/goog", get(goog::get))
}
