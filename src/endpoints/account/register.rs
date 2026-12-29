use crate::AppState;
use crate::db::schema::passkey_whitelist;
use crate::endpoints::CloudflareResponse;
use crate::endpoints::account::SameOrigin;
use crate::endpoints::account::message;
use crate::endpoints::account::oauth_state_rejected;
use crate::endpoints::account::register::AddEmailResult::AlreadyVerified;
use anyhow::Context as _;
use anyhow::bail;
use axum::Form;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use diesel::ExpressionMethods as _;
use diesel::OptionalExtension as _;
use diesel::QueryDsl as _;
use diesel_async::RunQueryDsl as _;
use serde::Deserialize;
use serde::Serialize;

enum AddEmailResult {
    StartedVerifying(uuid::Uuid),
    AlreadyVerified,
    TooRecent,
}

async fn cloudflare_add_email(
    client: &reqwest::Client,
    cloudflare_account_id: uuid::Uuid,
    cloudflare_api_token: &str,
    email: &str,
) -> anyhow::Result<AddEmailResult> {
    #[derive(Debug, Serialize)]
    struct CloudflareAddEmailBody<'e> {
        email: &'e str,
    }

    #[derive(Debug, Deserialize)]
    struct CloudflareAddedEmail {
        id: uuid::Uuid,
        verified: Option<chrono::DateTime<chrono::Utc>>,
    }

    let resp = client
        .post(format!(
            "https://api.cloudflare.com/client/v4/accounts/{}/email/routing/addresses",
            cloudflare_account_id.simple()
        ))
        .bearer_auth(cloudflare_api_token)
        .json(&CloudflareAddEmailBody { email })
        .send()
        .await?;

    let resp = resp
        .json::<CloudflareResponse<Option<CloudflareAddedEmail>>>()
        .await?;
    match (resp.result, resp.messages.first().map(|m| m.code)) {
        (Some(CloudflareAddedEmail { id, verified: None }), _) => {
            Ok(AddEmailResult::StartedVerifying(id))
        }
        (_, Some(2025)) => Ok(AddEmailResult::TooRecent),
        (Some(_), _) => Ok(AlreadyVerified),
        (r, c) => {
            // TODO: unknown stuff
            let errors = resp.errors.iter().map(|e| e.code).collect::<Vec<_>>();
            bail!(
                "cf post new email: unknown combination {:?}",
                (r, c, errors)
            );
        }
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct RegisterForm {
    email: String,
    // only here to be rejected: oauth pending state never drives registration
    state: Option<String>,
}

fn not_finished() -> Response {
    // TODO: begin registration; after the email proof, find_or_create_user_account
    // gives the account for this email, reusing one that goog sign-in already created
    message(
        StatusCode::NOT_IMPLEMENTED,
        "this email is verified, but the rest of registration isn't built yet",
    )
}

#[axum_macros::debug_handler]
pub(super) async fn post(
    State(state): State<AppState>,
    _same_origin: SameOrigin,
    Form(form): Form<RegisterForm>,
) -> crate::Result<Response> {
    if form.state.is_some() {
        return Ok(oauth_state_rejected());
    }

    let email = form.email.trim();
    if email.len() > 90 {
        return Ok(message(
            StatusCode::BAD_REQUEST,
            "you should get a shorter email",
        ));
    }

    let mut db = state.db_pool.get().await.context("acquire db")?;

    let row_opt = passkey_whitelist::table
        .select((
            passkey_whitelist::verified,
            passkey_whitelist::cloudflare_id.is_not_null(),
        ))
        .filter(passkey_whitelist::email.eq(email))
        .first::<(bool, bool)>(&mut db)
        .await
        .optional()?;
    drop(db);

    let Some((verified, known_to_cloudflare)) = row_opt else {
        // not whitelisted
        return Ok(message(StatusCode::FORBIDDEN, "see me"));
    };

    if verified {
        return Ok(not_finished());
    }
    if known_to_cloudflare {
        // TODO: allow second request to resend email, check whether it has been verified
        return Ok(message(
            StatusCode::CONFLICT,
            "a verification email has already been sent to this address",
        ));
    }

    let added = cloudflare_add_email(
        &state.http,
        state.cloudflare_account_id,
        &state.cloudflare_api_token,
        email,
    )
    .await;
    let row = passkey_whitelist::table.filter(passkey_whitelist::email.eq(email));
    match added {
        Ok(AddEmailResult::StartedVerifying(id)) => {
            let mut db = state.db_pool.get().await.context("acquire db")?;
            diesel::update(row)
                .set(passkey_whitelist::cloudflare_id.eq(id))
                .execute(&mut db)
                .await?;
            Ok(message(
                StatusCode::ACCEPTED,
                "check your inbox for a verification email from cloudflare",
            ))
        }
        Ok(AlreadyVerified) => {
            let mut db = state.db_pool.get().await.context("acquire db")?;
            diesel::update(row)
                .set(passkey_whitelist::verified.eq(true))
                .execute(&mut db)
                .await?;
            Ok(not_finished())
        }
        Ok(AddEmailResult::TooRecent) => Ok(message(
            StatusCode::TOO_MANY_REQUESTS,
            "a verification email was sent too recently, try again later",
        )),
        Err(err) => {
            eprintln!("register: {err:#}");
            Ok(message(
                StatusCode::BAD_GATEWAY,
                "couldn't start email verification",
            ))
        }
    }
}
