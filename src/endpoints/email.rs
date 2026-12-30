use crate::AppState;
use crate::db::PendingEmailKind;
use crate::db::schema::pending_email;
use crate::endpoints::SameOrigin;
use crate::endpoints::WithStatusCode as _;
use crate::endpoints::cookie::email_id_cookie_name;
use anyhow::Context as _;
use axum::Form;
use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::routing::post;
use axum_extra::extract::PrivateCookieJar;
use diesel::ExpressionMethods as _;
use diesel::OptionalExtension as _;
use diesel::QueryDsl as _;
use diesel_async::RunQueryDsl as _;
use reqwest::StatusCode;
use serde::Deserialize;
use serde::Serialize;

#[axum_macros::debug_handler]
pub async fn get_email(
    State(state): State<AppState>,
    _: SameOrigin,
    cookies: PrivateCookieJar,
) -> crate::Result<impl IntoResponse> {
    let mut db = state.db_pool.get().await.context("acquire db")?;

    const NOT_FOUND_MESSAGE: &str = "you have no pending email, or it was already answered";

    let email_id = cookies
        .get(email_id_cookie_name(&state))
        .and_then(|c| c.value().parse::<uuid::Uuid>().ok())
        .context(NOT_FOUND_MESSAGE)
        .with_status_code(StatusCode::BAD_REQUEST)?;

    let (email, kind, successfully_consumed) = pending_email::table
        .select((
            pending_email::email,
            pending_email::kind,
            pending_email::successfully_consumed,
        ))
        .filter(pending_email::id.eq(email_id))
        .get_result::<(String, PendingEmailKind, bool)>(&mut db)
        .await
        .optional()
        .context("db call failed")?
        .context(NOT_FOUND_MESSAGE)
        .with_status_code(StatusCode::BAD_REQUEST)?;

    #[derive(Debug, Serialize)]
    struct GetEmailResponse<'o> {
        email: &'o str,
        kind: PendingEmailKind,
        successfully_consumed: bool,
    }

    Ok(Json(&GetEmailResponse {
        email: &email,
        kind,
        successfully_consumed,
    })
    .into_response())
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum PostEnumForm {
    Otp { otp: String },
    Link { id: uuid::Uuid },
}

#[axum_macros::debug_handler]
pub async fn post_email(
    State(state): State<AppState>,
    cookies: PrivateCookieJar,
    Form(body): Form<PostEnumForm>,
) -> crate::Result<impl IntoResponse> {
    let email_id = cookies
        .get(email_id_cookie_name(&state))
        .and_then(|c| c.value().parse::<uuid::Uuid>().ok())
        .context("you have no valid pending email")
        .with_status_code(StatusCode::BAD_REQUEST)?;

    // todo: check what was passed

    Ok("todo")
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(get_email))
        .route("/", post(post_email))
}
