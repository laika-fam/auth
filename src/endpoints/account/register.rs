use crate::AppState;
use crate::db::schema::passkey_whitelist;
use crate::db::schema::user_;
use crate::endpoints::account::SameOrigin;
use crate::endpoints::account::message;
use anyhow::Context as _;
use axum::Form;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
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
    State(state): State<AppState>,
    _same_origin: SameOrigin,
    Form(form): Form<RegisterForm>,
) -> crate::Result<Response> {
    let email = form.email.trim();
    if email.len() > 90 {
        return Ok(message(
            StatusCode::BAD_REQUEST,
            "you should get a shorter email",
        ));
    }

    let mut db = state.db_pool.get().await.context("acquire db")?;
    let whitelisted = diesel::select(exists(
        passkey_whitelist::table.filter(passkey_whitelist::email.eq(email)),
    ))
    .get_result::<bool>(&mut db)
    .await?;

    if !whitelisted {
        return Ok(message(
            StatusCode::FORBIDDEN,
            "you are not on the whitelist",
        ));
    }

    let already_registered = diesel::select(exists(user_::table.filter(user_::email.eq(email))))
        .get_result::<bool>(&mut db)
        .await?;

    if already_registered {
        return Ok(message(
            StatusCode::CONFLICT,
            "you are already registered at this email! you should sign in instead",
        ));
    }

    todo!("if no associated user, send confirmation email")
}
