use crate::AppState;
use crate::EXTREMELY_LOUD_INCORRECT_BUZZER;
use crate::db::schema::group_whitelist;
use crate::endpoints::authorize::CLIENTS;
use crate::endpoints::authorize::found_redirect;
use crate::model::AuthCode;
use crate::model::SESSION_COOKIE_NAME;
use crate::model::Session;
use crate::model::SimpleUuidBuf;
use crate::model::WithStatusCode as _;
use anyhow::Context as _;
use anyhow::anyhow;
use axum::extract::OriginalUri;
use axum::extract::Query;
use axum::extract::State;
use axum::http::Response;
use axum::http::StatusCode;
use core::ops::Add as _;
use diesel::BoolExpressionMethods as _;
use diesel::ExpressionMethods as _;
use diesel::QueryDsl as _;
use diesel::dsl::exists;
use diesel_async::RunQueryDsl as _;
use serde::Deserialize;
use std::sync::Arc;
use tower_cookies::Cookie;

pub(crate) fn redirect_url(state: &AppState) -> String {
    format!("{}/oauth/cb/goog", state.issuer)
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum GoogQuery {
    Error { error: Box<str> },
    Ok { code: Box<str>, state: uuid::Uuid },
}

#[axum_macros::debug_handler]
pub(super) async fn get(
    State(state): State<AppState>,
    cookies: tower_cookies::Cookies,
    Query(query): Query<GoogQuery>,
    OriginalUri(uri): OriginalUri,
) -> crate::Result<Response<axum::body::Body>> {
    let (query_code, query_state) = match query {
        GoogQuery::Ok { code, state } => (code, state),
        GoogQuery::Error { error } => {
            return Err(anyhow!("google oauth died: {error}").into());
        }
    };

    // https://github.com/laggycomputer/pushflow
    #[derive(Debug, Deserialize)]
    struct GoogleExchangeResponse {
        access_token: Arc<str>,
        expires_in: u64,
        refresh_token: Arc<str>,
        // we don't yet deal with time-based access
        // https://developers.google.com/identity/protocols/oauth2/web-server#time-based-access
        // refresh_token_expires_in: u64,
        // scope: Box<str>,
        // always Bearer, for now (https://developers.google.com/identity/protocols/oauth2/web-server)
        // token_type: Box<str>,
    }

    let got_tokens_at = chrono::Utc::now();

    // https://developers.google.com/identity/openid-connect/openid-connect#exchangecode
    let tokens = state
        .http
        .post("https://oauth2.googleapis.com/token")
        .form(&[
            // silently enforces that state has to be in this format, not any UUID, which is fine
            ("code", &*query_code),
            ("client_id", &state.google_client_id),
            ("client_secret", &state.google_client_secret),
            ("redirect_uri", &redirect_url(&state)),
            ("grant_type", "authorization_code"),
        ])
        .send()
        .await?
        .error_for_status()
        .with_status_code(StatusCode::INTERNAL_SERVER_ERROR)?
        .json::<GoogleExchangeResponse>()
        .await?;

    // don't reorder this earlier; make sure google agrees this is valid
    // before we destroy our own data
    let mut backing_state = state
        .backing_oauth_states
        .remove(&query_state)
        .await
        .context(EXTREMELY_LOUD_INCORRECT_BUZZER)
        .with_status_code(StatusCode::BAD_REQUEST)?;

    // https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse
    #[derive(Debug, Deserialize)]
    struct GoogleUserInfoResponse {
        id: Arc<str>,
        email: Arc<str>,
        name: Arc<str>,
        picture: Option<Arc<str>>,
    }

    // surely the token has not expired already?
    let userinfo = state
        .http
        .get("https://www.googleapis.com/oauth2/v2/userinfo")
        .bearer_auth(&tokens.access_token)
        .send()
        .await?
        .error_for_status()?
        .json::<GoogleUserInfoResponse>()
        .await?;

    let mut db = state.db_pool.get().await.context("acquire db")?;

    let client_def = &CLIENTS[&backing_state.client_id];
    if let Some(group) = client_def.whitelist_group
        && !diesel::select(exists(
            group_whitelist::dsl::group_whitelist.filter(
                group_whitelist::group_
                    .eq(&group)
                    .and(group_whitelist::email.eq(&userinfo.email)),
            ),
        ))
        .get_result::<bool>(&mut db)
        .await?
    {
        let redirect_url = Arc::make_mut(&mut backing_state.redirect_uri);
        {
            let mut query_pairs = redirect_url.query_pairs_mut();
            query_pairs.append_pair("error", "access_denied");
            if let Some(passed_state) = backing_state.state {
                query_pairs.append_pair("state", &passed_state);
            }
        }
        return Ok(found_redirect(redirect_url.as_str()));
    }

    let session_id = uuid::Uuid::new_v4();
    let session = Arc::new(Session {
        user_id: Arc::from(format!("google_{}", userinfo.id).into_boxed_str()),
        email: userinfo.email,
        name: userinfo.name,
        picture: userinfo.picture,
        scope: backing_state.scope,
        google_access_token: Some(tokens.access_token),
        google_refresh_token: Some(tokens.refresh_token),
        google_token_expiry: Some(
            got_tokens_at.add(
                chrono::Duration::new(tokens.expires_in.cast_signed(), 0)
                    .context("duration overflow")?,
            ),
        ),
    });
    state.sessions.insert(session_id, session.clone()).await;
    let mut cookie = Cookie::new(
        SESSION_COOKIE_NAME,
        SimpleUuidBuf::from(session_id).as_ref().to_owned(),
    );

    cookie.set_http_only(true);
    cookie.set_expires(
        time::OffsetDateTime::from_unix_timestamp(
            chrono::Utc::now().add(state.session_ttl).timestamp(),
        )
        .context("this shouldn't overflow because it was valid in chrono")?,
    );
    cookie.set_path("/");

    if uri.scheme() == Some(&axum::http::uri::Scheme::HTTPS) {
        cookie.set_domain(
            uri.host()
                .context("there should be a host part of the request URI")?
                .to_owned(),
        );
        cookie.set_secure(true);
        cookie.set_same_site(tower_cookies::cookie::SameSite::None);
    } else {
        cookie.set_same_site(tower_cookies::cookie::SameSite::Lax);
    }

    cookies.add(cookie);

    let auth_code_id = uuid::Uuid::new_v4();
    state
        .auth_codes
        .insert(
            auth_code_id,
            Arc::new(AuthCode {
                session,
                client_id: backing_state.client_id,
                redirect_uri: backing_state.redirect_uri.clone(),
                nonce: backing_state.nonce,
                code_challenge: backing_state.code_challenge,
            }),
        )
        .await;

    let redirect_url = Arc::make_mut(&mut backing_state.redirect_uri);
    {
        let mut query_pairs = redirect_url.query_pairs_mut();
        query_pairs.append_pair("code", SimpleUuidBuf::from(auth_code_id).as_ref());
        if let Some(passed_state) = backing_state.state {
            query_pairs.append_pair("state", &passed_state);
        }
    }
    Ok(found_redirect(redirect_url.as_str()))
}
