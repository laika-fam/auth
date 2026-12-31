use crate::AppState;
use crate::db::PendingEmailKind;
use crate::db::find_or_create_user;
use crate::db::schema::passkey_whitelist;
use crate::db::schema::pending_email;
use crate::db::schema::user_;
use crate::endpoints::SameOrigin;
use crate::endpoints::WithStatusCode as _;
use crate::endpoints::cookie::BrowserId;
use crate::endpoints::cookie::PendingEmailId;
use crate::endpoints::cookie::SessionCookie;
use crate::endpoints::cookie::UuidInCookie;
use crate::endpoints::response::found_redirect;
use crate::endpoints::response::message;
use crate::model::AccountProvenance;
use crate::model::Session;
use crate::model::UserId;
use anyhow::Context as _;
use axum::Form;
use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::response::Response;
use axum::routing::get;
use axum::routing::post;
use axum_extra::extract::PrivateCookieJar;
use core::ops::Add as _;
use diesel::BoolExpressionMethods as _;
use diesel::ExpressionMethods as _;
use diesel::HasQuery;
use diesel::OptionalExtension as _;
use diesel::QueryDsl as _;
use diesel::SelectableHelper as _;
use diesel::dsl::exists;
use diesel_async::AsyncConnection as _;
use diesel_async::RunQueryDsl as _;
use hmac::Hmac;
use hmac::KeyInit as _;
use hmac::Mac as _;
use serde::Deserialize;
use serde::Serialize;
use sha2::Sha256;
use std::sync::Arc;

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

// Standalone Google-free sessions use the same scopes as standalone Google sign-in.
const GOOGLE_FREE_SCOPE: &str = "openid email profile";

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

enum RegisterConsume {
    Completed {
        email: String,
        given_name: String,
        family_name: Option<String>,
        user_id: UserId,
    },
    ProofGone,
    UserGone,
}

fn account_display_name(given_name: &str, family_name: Option<&str>) -> String {
    match family_name.map(str::trim).filter(|name| !name.is_empty()) {
        Some(family_name) => format!("{given_name} {family_name}"),
        None => given_name.to_owned(),
    }
}

async fn delete_pending_email(
    db: &mut diesel_async::AsyncPgConnection,
    email_id: uuid::Uuid,
) -> anyhow::Result<()> {
    diesel::delete(pending_email::table.filter(pending_email::id.eq(email_id)))
        .execute(db)
        .await
        .context("delete pending email")?;
    Ok(())
}

#[axum_macros::debug_handler]
pub async fn post_otp(
    State(state): State<AppState>,
    _: SameOrigin,
    email_id: UuidInCookie<PendingEmailId>,
    browser_id: UuidInCookie<BrowserId>,
    mut cookies: PrivateCookieJar,
    Form(body): Form<PostOtpForm>,
) -> crate::Result<Response> {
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
        delete_pending_email(&mut db, email_id).await?;
        return Ok(message(
            StatusCode::FORBIDDEN,
            "this email has expired; request another one, if you dare",
        ));
    }

    if base.attempt_no >= MAX_OTP_ATTEMPTS {
        delete_pending_email(&mut db, email_id).await?;
        return Ok(message(
            StatusCode::FORBIDDEN,
            "too many wrong answers; request another email",
        ));
    }

    if Some(base.browser_id) != browser_id.value {
        return Ok(message(StatusCode::FORBIDDEN, "nice csrf"));
    }

    if base.successfully_consumed {
        return Ok(message(
            StatusCode::CONFLICT,
            "someone has already consumed this email",
        ));
    }

    #[expect(clippy::unwrap_used, reason = "hmac key size is variable")]
    let mut mac = Hmac::<Sha256>::new_from_slice(&state.hmac_secret).unwrap();
    mac.update(body.otp.as_bytes());

    let Ok(()) = mac.verify_slice(&expected_otp_hash) else {
        let attempt_no = diesel::update(pending_email::table)
            .set(pending_email::attempt_no.eq(pending_email::attempt_no.add(1)))
            .filter(pending_email::id.eq(email_id))
            .returning(pending_email::attempt_no)
            .get_result::<i64>(&mut db)
            .await
            .optional()
            .context("record wrong otp attempt")?
            .context("you have no valid pending email")
            .with_status_code(StatusCode::UNAUTHORIZED)?;

        if attempt_no >= MAX_OTP_ATTEMPTS {
            delete_pending_email(&mut db, email_id).await?;
            return Ok(message(
                StatusCode::FORBIDDEN,
                "too many wrong answers; request another email",
            ));
        }

        return Ok(message(
            StatusCode::FORBIDDEN,
            "wrong OTP, try again (you have limited attempts)",
        ));
    };

    if base.kind != PendingEmailKind::Register {
        return Ok(message(
            StatusCode::FORBIDDEN,
            "this email proof cannot be completed yet",
        ));
    }

    let consumed = db
        .transaction(async |mut txn| {
            let Some((email, given_name, family_name)) = diesel::delete(
                pending_email::table.filter(
                    pending_email::id
                        .eq(email_id)
                        .and(pending_email::kind.eq(PendingEmailKind::Register)),
                ),
            )
            .returning((
                pending_email::email,
                pending_email::given_name,
                pending_email::family_name,
            ))
            .get_result::<(String, String, String)>(&mut txn)
            .await
            .optional()
            .context("consume registration proof")?
            else {
                return anyhow::Ok(RegisterConsume::ProofGone);
            };

            diesel::delete(
                pending_email::table.filter(
                    pending_email::email
                        .eq(&email)
                        .and(pending_email::kind.eq(PendingEmailKind::Register)),
                ),
            )
            .execute(&mut txn)
            .await
            .context("invalidate other registration proofs")?;

            let user_id = find_or_create_user(
                txn,
                AccountProvenance::Local,
                &email,
                &given_name,
                Some(&family_name),
            )
            .await?;

            let Some((stored_given_name, stored_family_name)) = user_::table
                .select((user_::given_name, user_::family_name))
                .filter(user_::id.eq(user_id.0))
                .get_result::<(String, Option<String>)>(&mut txn)
                .await
                .optional()
                .context("reload registered user")?
            else {
                return anyhow::Ok(RegisterConsume::UserGone);
            };

            anyhow::Ok(RegisterConsume::Completed {
                email,
                given_name: stored_given_name,
                family_name: stored_family_name,
                user_id,
            })
        })
        .await?;

    drop(db);

    let RegisterConsume::Completed {
        email,
        given_name,
        family_name,
        user_id,
    } = consumed
    else {
        return Ok(match consumed {
            RegisterConsume::ProofGone => message(
                StatusCode::CONFLICT,
                "someone has already consumed this email",
            ),
            RegisterConsume::UserGone => {
                message(StatusCode::FORBIDDEN, "this account is no longer available")
            }
            RegisterConsume::Completed { .. } => message(
                StatusCode::INTERNAL_SERVER_ERROR,
                "registration did not finish",
            ),
        });
    };

    let mut db = state.db_pool.get().await.context("acquire db")?;
    let user_exists = diesel::select(exists(user_::table.filter(user_::id.eq(user_id.0))))
        .get_result::<bool>(&mut db)
        .await
        .context("recheck registered user")?;
    let whitelisted = diesel::select(exists(
        passkey_whitelist::table.filter(passkey_whitelist::email.eq(&email)),
    ))
    .get_result::<bool>(&mut db)
    .await
    .context("recheck passkey whitelist")?;
    drop(db);

    if !user_exists {
        return Ok(message(
            StatusCode::FORBIDDEN,
            "this account is no longer available",
        ));
    }
    if !whitelisted {
        return Ok(message(
            StatusCode::FORBIDDEN,
            "you are not on the whitelist",
        ));
    }

    let session_id = uuid::Uuid::new_v4();
    let session = Arc::new(Session {
        user_id,
        email: Arc::from(email),
        email_verified: true,
        name: Arc::from(account_display_name(&given_name, family_name.as_deref())),
        given_name: Some(Arc::from(given_name)),
        family_name: family_name.map(Arc::from),
        picture: None,
        locale: None,
        scope: Arc::from(GOOGLE_FREE_SCOPE),
        google_access_token: None,
        has_google_grant: false,
        google_token_expiry: None,
    });
    state.sessions.insert(session_id, session).await;

    let mut cookie = UuidInCookie::<SessionCookie>::make(&state, session_id);
    cookie.set_expires(time::OffsetDateTime::now_utc().add(state.session_ttl));
    cookies = cookies.add(cookie);
    cookies = cookies.remove(UuidInCookie::<PendingEmailId>::remove(&state));

    let mut response = found_redirect("/", Some(cookies));
    *response.status_mut() = StatusCode::SEE_OTHER;
    Ok(response)
}

#[axum_macros::debug_handler]
pub async fn post_link() -> &'static str {
    // Keep the handler async for axum; `debug_handler` swallows a function-level `expect`.
    core::future::ready(()).await;
    "todo"
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(get_email))
        .route("/otp", post(post_otp))
        .route("/link", get(post_link))
}
