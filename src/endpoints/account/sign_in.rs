use crate::AppState;
use crate::db::PendingEmailKind;
use crate::db::schema::local_whitelist;
use crate::db::schema::user_;
use crate::endpoints::SameOrigin;
use crate::endpoints::callback::standalone_email_allowed;
use crate::endpoints::email;
use crate::endpoints::response::message;
use anyhow::Context as _;
use axum::Form;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum_extra::extract::PrivateCookieJar;
use diesel::ExpressionMethods as _;
use diesel::OptionalExtension as _;
use diesel::QueryDsl as _;
use diesel::dsl::exists;
use diesel_async::RunQueryDsl as _;
use serde::Deserialize;

const SIGN_IN_UNAVAILABLE: &str = "sign-in is not available";

#[derive(Debug, Deserialize)]
pub(super) struct SignInEmailForm {
    email: String,
}

#[axum_macros::debug_handler]
pub(super) async fn post_email(
    _: SameOrigin,
    State(state): State<AppState>,
    cookies: PrivateCookieJar,
    Form(form): Form<SignInEmailForm>,
) -> crate::Result<Response> {
    let mut db = state.db_pool.get().await.context("db down?")?;

    let email_trimmed = form.email.trim();

    let Some((given_name, family_name)) = user_::table
        .select((user_::given_name, user_::family_name))
        .filter(user_::email.eq(email_trimmed))
        .get_result::<(String, Option<String>)>(&mut db)
        .await
        .optional()
        .context("can't look up accounts")?
    else {
        return Ok(message(StatusCode::FORBIDDEN, SIGN_IN_UNAVAILABLE));
    };

    if !diesel::select(exists(
        local_whitelist::table.filter(local_whitelist::email.eq(email_trimmed)),
    ))
    .get_result::<bool>(&mut db)
    .await
    .context("check local whitelist")?
    {
        return Ok(message(StatusCode::FORBIDDEN, SIGN_IN_UNAVAILABLE));
    }

    if !standalone_email_allowed(&mut db, email_trimmed).await? {
        return Ok(message(
            StatusCode::FORBIDDEN,
            "you are not whitelisted for this service",
        ));
    }

    email::generate::make_and_send(
        &state,
        db,
        cookies,
        PendingEmailKind::SignInStandalone,
        email_trimmed,
        &given_name,
        family_name.as_deref(),
        None,
        "/sign-in",
    )
    .await
}
