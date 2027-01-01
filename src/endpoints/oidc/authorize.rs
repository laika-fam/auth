use crate::AppState;
use crate::EXTREMELY_LOUD_INCORRECT_BUZZER;
use crate::db::schema::local_whitelist;
use crate::endpoints::cookie::BrowserId;
use crate::endpoints::cookie::SessionCookie;
use crate::endpoints::cookie::UuidInCookie;
use crate::endpoints::oidc;
use crate::endpoints::response::found_redirect;
use crate::endpoints::response::redirect_error;
use crate::model::AuthCode;
use crate::model::BackingOauthState;
use crate::model::Session;
use crate::model::SimpleUuidBuf;
use anyhow::Context as _;
use axum::extract::Query;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse as _;
use axum::response::Response;
use axum_extra::extract::PrivateCookieJar;
use diesel::ExpressionMethods as _;
use diesel::QueryDsl as _;
use diesel::dsl::exists;
use diesel_async::RunQueryDsl as _;
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::Arc;

#[derive(Debug, Deserialize, Copy, Clone, Hash, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum PromptType {
    None,
    Consent,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AuthorizeQuery {
    response_type: Box<str>,
    client_id: Arc<str>,
    redirect_uri: Arc<url::Url>,
    #[serde(default)]
    nonce: Option<Arc<str>>,
    scope: Arc<str>,
    state: Option<Arc<str>>,
    code_challenge: Arc<str>,
    code_challenge_method: Box<str>,
    prompt: Option<PromptType>,
}

#[axum_macros::debug_handler]
pub(crate) async fn get(
    State(state): State<AppState>,
    cookies: PrivateCookieJar,
    sess: UuidInCookie<SessionCookie>,
    Query(query): Query<AuthorizeQuery>,
) -> crate::Result<Response<axum::body::Body>> {
    let redirect_uri = Arc::into_inner(query.redirect_uri)
        .context("redirect_uri is newly deserialized thus solely owned")?;

    if !oidc::client_redirect_ok(&query.client_id, redirect_uri.as_str()) {
        return Ok((StatusCode::BAD_REQUEST, EXTREMELY_LOUD_INCORRECT_BUZZER).into_response());
    }

    if &*query.response_type != "code" {
        return Ok(redirect_error(
            Cow::Owned(redirect_uri),
            "unsupported_response_type",
            Some(EXTREMELY_LOUD_INCORRECT_BUZZER),
            query.state.as_deref(),
            cookies,
        ));
    }

    if &*query.code_challenge_method != "S256" {
        return Ok(redirect_error(
            Cow::Owned(redirect_uri),
            "invalid_request",
            Some(EXTREMELY_LOUD_INCORRECT_BUZZER),
            query.state.as_deref(),
            cookies,
        ));
    }

    let mut db = state.db_pool.get().await.context("db down?")?;

    if let Some(sess_id) = sess.value
        && let Some(sess_state) = crate::db::get_session(&mut db, sess_id).await?
        && query.prompt != Some(PromptType::Consent)
        && {
            let session_scopes = sess_state.scope.split(' ').collect::<HashSet<&str>>();
            query.scope.split(' ').all(|s| session_scopes.contains(s))
        }
        // a session this client doesn't accept falls through to sign-in, so the user can switch
        && oidc::oauth_email_allowed(&mut db, &query.client_id, &sess_state.email).await?
        && (sess_state.has_google_grant
            || diesel::select(exists(
                local_whitelist::table.filter(local_whitelist::email.eq(&sess_state.email)),
            ))
            .get_result::<bool>(&mut db)
            .await?)
    {
        let auth_code = uuid::Uuid::new_v4();

        crate::db::insert_auth_code(
            &mut db,
            auth_code,
            &AuthCode {
                session: Arc::new(Session {
                    scope: query.scope,
                    ..sess_state
                }),
                client_id: query.client_id.clone(),
                redirect_uri: Arc::new(redirect_uri.clone()),
                nonce: query.nonce.clone(),
                code_challenge: query.code_challenge.clone(),
            },
            state.auth_code_ttl,
        )
        .await?;
        drop(db);

        let mut ret = redirect_uri;
        {
            let mut query_pairs = ret.query_pairs_mut();
            query_pairs.append_pair("code", SimpleUuidBuf::from(auth_code).as_ref());
            if let Some(ref state) = query.state {
                query_pairs.append_pair("state", state);
            }
        }

        return Ok(found_redirect(String::from(ret), None));
    }

    if query.prompt == Some(PromptType::None) {
        drop(db);
        let mut ret = redirect_uri;
        {
            let mut query_pairs = ret.query_pairs_mut();
            query_pairs.append_pair("error", "login_required");
            if let Some(ref state) = query.state {
                query_pairs.append_pair("state", state);
            }
        }

        return Ok(found_redirect(String::from(ret), None));
    }

    let (browser_id, cookies) = BrowserId::get_or_create(&state, cookies);

    let state_id = {
        let backing_state = BackingOauthState {
            client_id: query.client_id,
            redirect_uri: Arc::new(redirect_uri.clone()),
            state: query.state,
            nonce: query.nonce,
            code_challenge: query.code_challenge,
            scope: query.scope,
            browser_id,
            reconsent_for: None,
        };
        let id = uuid::Uuid::new_v4();
        crate::db::insert_backing_oauth_state(
            &mut db,
            id,
            &backing_state,
            state.backing_oauth_state_ttl,
        )
        .await?;
        id
    };

    Ok(found_redirect(
        format!("/oidc/choose?state={}", state_id.simple()),
        Some(cookies),
    ))
}
