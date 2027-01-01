use crate::AppState;
use crate::db::PendingEmailKind;
use crate::db::schema::passkey_whitelist;
use crate::endpoints::SameOrigin;
use crate::endpoints::email;
use crate::endpoints::response::message;
use anyhow::Context as _;
use axum::Form;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum_extra::extract::PrivateCookieJar;
use diesel::ExpressionMethods as _;
use diesel::QueryDsl as _;
use diesel::dsl::exists;
use diesel_async::RunQueryDsl as _;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub(super) struct RegisterForm {
    email: String,
    given_name: String,
    family_name: String,
}

#[axum_macros::debug_handler]
pub(super) async fn post(
    _: SameOrigin,
    State(state): State<AppState>,
    cookies: PrivateCookieJar,
    Form(form): Form<RegisterForm>,
) -> crate::Result<Response> {
    let mut db = state.db_pool.get().await.context("db down?")?;

    let email_trimmed = form.email.trim();
    let whitelisted = diesel::select(exists(
        passkey_whitelist::table.filter(passkey_whitelist::email.eq(email_trimmed)),
    ))
    .get_result::<bool>(&mut db)
    .await?;

    if !whitelisted {
        return Ok(message(
            StatusCode::FORBIDDEN,
            "you are not on the whitelist",
        ));
    }

    email::generate::make_and_send(
        &state,
        db,
        cookies,
        PendingEmailKind::Register,
        email_trimmed,
        &form.given_name,
        Some(&form.family_name),
        None,
        "/register/confirm",
    )
    .await
}
