use crate::AppState;
use crate::db::PendingEmailKind;
use crate::db::schema::pending_email;
use crate::endpoints::SameOrigin;
use crate::endpoints::WithStatusCode as _;
use crate::endpoints::cookie::BrowserId;
use crate::endpoints::cookie::PendingEmailId;
use crate::endpoints::cookie::UuidInCookie;
use anyhow::Context as _;
use axum::Form;
use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::routing::post;
use core::ops::Add as _;
use diesel::ExpressionMethods as _;
use diesel::HasQuery;
use diesel::OptionalExtension as _;
use diesel::QueryDsl as _;
use diesel::SelectableHelper as _;
use diesel_async::RunQueryDsl as _;
use hmac::Hmac;
use hmac::KeyInit as _;
use hmac::Mac as _;
use reqwest::StatusCode;
use serde::Deserialize;
use serde::Serialize;
use sha2::Sha256;

#[axum_macros::debug_handler]
pub async fn get_email(
    State(state): State<AppState>,
    _: SameOrigin,
    email_id: UuidInCookie<PendingEmailId>,
) -> crate::Result<impl IntoResponse> {
    let mut db = state.db_pool.get().await.context("acquire db")?;

    const NOT_FOUND_MESSAGE: &str = "you have no pending email, or it was already answered";

    let email_id = email_id
        .value
        .context(NOT_FOUND_MESSAGE)
        .with_status_code(StatusCode::UNAUTHORIZED)?;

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
        .with_status_code(StatusCode::UNAUTHORIZED)?;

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

const MAX_OTP_ATTEMPTS: i64 = 5;

#[derive(Debug, HasQuery)]
#[diesel(table_name = pending_email)]
struct PendingEmailBaseSelect {
    kind: PendingEmailKind,
    browser_id: uuid::Uuid,
    attempt_no: i64,
    successfully_consumed: bool,
    #[diesel(select_expression = pending_email::expires.lt(diesel::dsl::now))]
    expired: bool,
}

#[derive(Debug, Deserialize)]
pub struct PostOtpForm {
    otp: String,
}

#[axum_macros::debug_handler]
pub async fn post_otp(
    State(state): State<AppState>,
    email_id: UuidInCookie<PendingEmailId>,
    browser_id: UuidInCookie<BrowserId>,
    Form(body): Form<PostOtpForm>,
) -> crate::Result<impl IntoResponse> {
    let email_id = email_id
        .value
        .context("you have no valid pending email")
        .with_status_code(StatusCode::UNAUTHORIZED)?;

    let mut db = state.db_pool.get().await.context("acquire db")?;

    // todo: check what was passed
    let (base, expected_otp_hash) = pending_email::table
        .select((PendingEmailBaseSelect::as_select(), pending_email::otp_hash))
        .filter(pending_email::id.eq(email_id))
        .get_result::<(PendingEmailBaseSelect, Vec<u8>)>(&mut db)
        .await
        .optional()
        .context("cannot query db")?
        .context("you have no valid pending email")
        .with_status_code(StatusCode::UNAUTHORIZED)?;

    if base.expired {
        return Ok((
            StatusCode::FORBIDDEN,
            "this email has expired; request another one, if you dare",
        ));
    }

    if base.attempt_no >= MAX_OTP_ATTEMPTS {
        return Ok((
            StatusCode::FORBIDDEN,
            "too many wrong answers; request another email",
        ));
    }

    if Some(base.browser_id) != browser_id.value {
        return Ok((StatusCode::FORBIDDEN, "nice csrf"));
    }

    if base.successfully_consumed {
        return Ok((
            StatusCode::CONFLICT,
            "someone has already consumed this email",
        ));
    }

    #[expect(clippy::unwrap_used, reason = "hmac key size is variable")]
    let mut mac = Hmac::<Sha256>::new_from_slice(&state.hmac_secret).unwrap();
    mac.update(body.otp.as_bytes());

    let Ok(_) = mac.verify_slice(&expected_otp_hash) else {
        let _ = diesel::update(pending_email::table)
            .set(pending_email::attempt_no.eq(pending_email::attempt_no.add(1)))
            .filter(pending_email::id.eq(email_id))
            .execute(&mut db)
            .await;
        return Ok((
            StatusCode::FORBIDDEN,
            "wrong OTP, try again (you have limited attempts)",
        ));
    };

    todo!("depends what kind of email this was, delegate")
}

#[axum_macros::debug_handler]
pub async fn post_link() -> &'static str {
    "todo"
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(get_email))
        .route("/otp", post(post_otp))
        .route("/link", get(post_link))
}
