use crate::AppState;
use axum::Router;
use axum::routing::post;

mod goog {
    use crate::AppState;
    use crate::endpoints::callback::goog::redirect_url_from_goog;
    use crate::endpoints::found_redirect;
    use crate::model::SimpleUuidBuf;
    use anyhow::Context as _;
    use axum::Form;
    use axum::extract::State;
    use axum::response::IntoResponse as _;
    use axum::response::Response;
    use reqwest::StatusCode;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    pub(super) struct GoogForm {
        state: uuid::Uuid,
    }

    #[axum_macros::debug_handler]
    pub(super) async fn post(
        State(state): State<AppState>,
        Form(form): Form<GoogForm>,
    ) -> crate::Result<Response> {
        let Some(backing_state) = state.backing_oauth_states.get(&form.state).await else {
            return Ok((StatusCode::BAD_REQUEST, "i don't recognize that state").into_response());
        };

        let mut url = url::Url::parse("https://accounts.google.com/o/oauth2/v2/auth")
            .context("parse base goog oauth url")?;
        {
            let mut query_pairs = url.query_pairs_mut();
            query_pairs.append_pair("client_id", &state.google_client_id);
            query_pairs.append_pair("redirect_uri", &redirect_url_from_goog(&state));
            query_pairs.append_pair("response_type", "code");
            query_pairs.append_pair("scope", &backing_state.scope);
            query_pairs.append_pair("access_type", "offline");
            query_pairs.append_pair("state", SimpleUuidBuf::from(form.state).as_ref());
            query_pairs.append_pair("prompt", "consent");
            query_pairs.append_pair("hl", "en-GB");
        }

        Ok(found_redirect(String::from(url))?.into_response())
    }
}

mod email {
    use crate::AppState;
    use crate::db::schema::passkey_whitelist;
    use crate::endpoints::CloudflareResponse;
    use crate::endpoints::login::choice::email::AddEmailResult::AlreadyVerified;
    use crate::endpoints::redirect_error;
    use anyhow::Context as _;
    use anyhow::bail;
    use axum::Form;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::response::IntoResponse as _;
    use axum::response::Response;
    use diesel::ExpressionMethods as _;
    use diesel::OptionalExtension as _;
    use diesel::QueryDsl as _;
    use diesel_async::RunQueryDsl as _;
    use serde::Deserialize;
    use serde::Serialize;
    use std::borrow::Cow;
    use std::sync::Arc;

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
                bail!("cf post new email: unknown combination {:?}", (r, c));
            }
        }
    }

    #[derive(Debug, Deserialize)]
    pub(super) struct RegisterForm {
        state: uuid::Uuid,
        email: String,
    }

    #[axum_macros::debug_handler]
    pub(super) async fn post_register(
        State(state): State<AppState>,
        Form(form): Form<RegisterForm>,
    ) -> crate::Result<Response> {
        let Some(backing_state) = state.backing_oauth_states.remove(&form.state).await else {
            return Ok((StatusCode::BAD_REQUEST, "i don't recognize that state").into_response());
        };

        dbg!(Arc::strong_count(&backing_state.redirect_uri));

        let email = form.email.trim();
        if email.len() > 90 {
            return Ok(redirect_error(
                Cow::Borrowed(&backing_state.redirect_uri),
                "access_denied",
                Some("you should get a shorter email"),
                backing_state.state.as_deref(),
            )?);
        }

        let mut db = state.db_pool.get().await.context("acquire db")?;

        let row_opt = passkey_whitelist::table
            .select((
                passkey_whitelist::verified,
                passkey_whitelist::cloudflare_id.is_null(),
            ))
            .filter(passkey_whitelist::email.eq(email))
            .first::<(bool, bool)>(&mut db)
            .await
            .optional()?;

        let Some((verified, known_to_cloudflare)) = row_opt else {
            // not whitelisted
            return Ok(redirect_error(
                Cow::Borrowed(&backing_state.redirect_uri),
                "access_denied",
                Some("see me"),
                backing_state.state.as_deref(),
            )?);
        };

        if !verified {
            if !known_to_cloudflare {
                todo!("call cloudflare_add_email")
            } else {
                todo!("tell user email has already been sent, allow second request to resend email")
            }
        }
        // put state back!!
        todo!("check if already registered, otherwise begin registration")
    }
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/goog", post(goog::post))
        .route("/register", post(email::post_register))
}
