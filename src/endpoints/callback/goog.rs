use crate::AppState;
use crate::EXTREMELY_LOUD_INCORRECT_BUZZER;
use crate::db::schema::google_grant;
use crate::endpoints::authorize::oauth_email_allowed;
use crate::endpoints::authorize::standalone_email_allowed;
use crate::endpoints::found_redirect;
use crate::endpoints::redirect_error;
use crate::model::AuthCode;
use crate::model::GoogleGrantInsert;
use crate::model::SESSION_COOKIE_NAME;
use crate::model::Session;
use crate::model::SimpleUuidBuf;
use crate::model::WithStatusCode as _;
use anyhow::Context as _;
use axum::extract::OriginalUri;
use axum::extract::Query;
use axum::extract::State;
use axum::http::Response;
use axum::http::StatusCode;
use core::ops::Add as _;
use diesel::BoolExpressionMethods as _;
use diesel::ExpressionMethods as _;
use diesel::OptionalExtension as _;
use diesel::QueryDsl as _;
use diesel_async::RunQueryDsl as _;
use serde::Deserialize;
use std::borrow::Cow;
use std::sync::Arc;
use tower_cookies::Cookie;

pub(crate) fn redirect_url_from_goog(state: &AppState) -> String {
    format!("{}/oauth/cb/goog", state.issuer)
}

// every account shares one grant across clients, so google is always asked for the same scopes.
// matches the scopes advertised in discovery, so a later oauth client can reuse the session
const GOOG_SCOPE: &str = "openid email profile";

// consent_for is the goog account id to re-consent; without it the user only picks an account
pub(crate) fn goog_authorize_url(
    state: &AppState,
    state_id: uuid::Uuid,
    consent_for: Option<&str>,
) -> anyhow::Result<url::Url> {
    let mut url = url::Url::parse("https://accounts.google.com/o/oauth2/v2/auth")
        .context("parse base goog oauth url")?;
    {
        let mut query_pairs = url.query_pairs_mut();
        query_pairs.append_pair("client_id", &state.google_client_id);
        query_pairs.append_pair("redirect_uri", &redirect_url_from_goog(state));
        query_pairs.append_pair("response_type", "code");
        query_pairs.append_pair("scope", GOOG_SCOPE);
        query_pairs.append_pair("access_type", "offline");
        query_pairs.append_pair("state", SimpleUuidBuf::from(state_id).as_ref());
        if let Some(goog_id) = consent_for {
            query_pairs.append_pair("prompt", "consent");
            query_pairs.append_pair("login_hint", goog_id);
        } else {
            query_pairs.append_pair("prompt", "select_account");
        }
        query_pairs.append_pair("hl", "en-GB");
    }
    Ok(url)
}

const STANDALONE_GOOG_COOKIE_NAME: &str = "goog_state";

pub(crate) fn standalone_goog_cookie(state: &AppState, value: String) -> Cookie<'static> {
    let mut cookie = Cookie::new(STANDALONE_GOOG_COOKIE_NAME, value);
    cookie.set_http_only(true);
    cookie.set_path("/oauth/cb/goog");

    cookie.set_same_site(tower_cookies::cookie::SameSite::Lax);
    if state.issuer.starts_with("https://") {
        cookie.set_secure(true);
    }
    cookie
}

fn take_standalone_cookie(
    state: &AppState,
    cookies: &tower_cookies::Cookies,
    query_state: uuid::Uuid,
) -> bool {
    let valid = cookies
        .get(STANDALONE_GOOG_COOKIE_NAME)
        .is_some_and(|c| c.value().parse::<uuid::Uuid>() == Ok(query_state));
    if valid {
        cookies.remove(standalone_goog_cookie(state, String::new()));
    }

    valid
}

#[derive(Debug, Deserialize)]
pub(crate) struct GoogleUserInfo {
    pub id: Arc<str>,
    pub email: Arc<str>,
    #[serde(default)]
    pub verified_email: bool,
    pub name: Arc<str>,
    pub given_name: Option<Arc<str>>,
    pub family_name: Option<Arc<str>>,
    pub picture: Option<Arc<str>>,
    pub locale: Option<Arc<str>>,
}

impl GoogleUserInfo {
    pub(crate) fn user_id(&self) -> Arc<str> {
        Arc::from(format!("google_{}", self.id).into_boxed_str())
    }
}

pub(crate) async fn fetch_userinfo(
    http: &reqwest::Client,
    access_token: &str,
) -> anyhow::Result<GoogleUserInfo> {
    http.get("https://www.googleapis.com/oauth2/v2/userinfo")
        .bearer_auth(access_token)
        .send()
        .await?
        .error_for_status()?
        .json::<GoogleUserInfo>()
        .await
        .context("parse goog userinfo")
}

#[derive(Debug, Deserialize)]
pub(crate) struct GoogleRefreshResponse {
    pub access_token: Arc<str>,
    pub expires_in: u64,
    pub scope: Option<Box<str>>,
}

pub(crate) enum GoogleRefreshError {
    // google says this refresh token is dead
    InvalidGrant,
    // anything else: network trouble, outages, misconfigured credentials
    Failed,
}

fn is_invalid_grant(status: StatusCode, body: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct GoogleError {
        error: Box<str>,
    }

    status.is_client_error()
        && serde_json::from_slice::<GoogleError>(body)
            .is_ok_and(|body| &*body.error == "invalid_grant")
}

async fn refresh_grant(
    state: &AppState,
    refresh_token: &str,
) -> Result<GoogleRefreshResponse, GoogleRefreshError> {
    let response = state
        .http
        .post("https://oauth2.googleapis.com/token")
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", state.google_client_id.as_ref()),
            ("client_secret", state.google_client_secret.as_ref()),
        ])
        .send()
        .await
        .map_err(|_| GoogleRefreshError::Failed)?;

    let status = response.status();
    if status.is_success() {
        return response
            .json::<GoogleRefreshResponse>()
            .await
            .map_err(|_| GoogleRefreshError::Failed);
    }
    match response.bytes().await {
        Ok(body) if is_invalid_grant(status, &body) => Err(GoogleRefreshError::InvalidGrant),
        _ => Err(GoogleRefreshError::Failed),
    }
}

// refreshes and, only when google rejects the grant, clears the stored token
pub(crate) async fn refresh_stored_grant(
    state: &AppState,
    user_id: &str,
    refresh_token: &str,
) -> Result<GoogleRefreshResponse, GoogleRefreshError> {
    let result = refresh_grant(state, refresh_token).await;
    if matches!(result, Err(GoogleRefreshError::InvalidGrant))
        && let Ok(mut db) = state.db_pool.get().await
    {
        // matching on the token keeps a newer grant saved by a concurrent sign-in
        let _ = diesel::update(
            google_grant::table.filter(
                google_grant::user_id
                    .eq(user_id)
                    .and(google_grant::refresh_token.eq(refresh_token)),
            ),
        )
        .set(google_grant::refresh_token.eq(None::<&str>))
        .execute(&mut db)
        .await;
    }
    result
}

// google answers with its long-form scope names
fn normalize_scope(scope: &str) -> String {
    let mut scopes = scope
        .split(' ')
        .filter(|s| !s.is_empty())
        .map(|s| match s {
            "https://www.googleapis.com/auth/userinfo.email" => "email",
            "https://www.googleapis.com/auth/userinfo.profile" => "profile",
            other => other,
        })
        .collect::<Vec<_>>();
    scopes.sort_unstable();
    scopes.dedup();
    scopes.join(" ")
}

fn covers_goog_scope(scope: &str) -> bool {
    GOOG_SCOPE
        .split(' ')
        .all(|needed| scope.split(' ').any(|granted| granted == needed))
}

// makes sure a usable grant is stored for this account. false means the user has to consent
async fn ensure_grant(
    state: &AppState,
    mut db: diesel_async::pooled_connection::deadpool::Object<diesel_async::AsyncPgConnection>,
    user_id: &str,
    issued_token: Option<&str>,
    issued_scope: Option<&str>,
) -> anyhow::Result<bool> {
    if let Some(refresh_token) = issued_token {
        // an omitted scope means the requested scopes were granted
        let scope = normalize_scope(issued_scope.unwrap_or(GOOG_SCOPE));
        if !covers_goog_scope(&scope) {
            return Ok(false);
        }
        diesel::insert_into(google_grant::table)
            .values(GoogleGrantInsert {
                user_id,
                refresh_token,
                scope: &scope,
            })
            .on_conflict(google_grant::user_id)
            .do_update()
            .set((
                google_grant::refresh_token.eq(refresh_token),
                google_grant::scope.eq(&scope),
            ))
            .execute(&mut db)
            .await
            .context("store goog grant")?;
        return Ok(true);
    }

    let stored = google_grant::table
        .select((google_grant::refresh_token, google_grant::scope))
        .filter(google_grant::user_id.eq(user_id))
        .first::<(Option<String>, String)>(&mut db)
        .await
        .optional()
        .context("load goog grant")?;
    drop(db);

    let Some((Some(refresh_token), stored_scope)) = stored else {
        return Ok(false);
    };

    let refreshed = match refresh_stored_grant(state, user_id, &refresh_token).await {
        Ok(refreshed) => refreshed,
        Err(GoogleRefreshError::InvalidGrant) => return Ok(false),
        // forcing consent here would mint another token over a passing failure
        Err(GoogleRefreshError::Failed) => anyhow::bail!("goog refresh token could not be renewed"),
    };

    let Some(granted) = refreshed.scope.as_deref().map(normalize_scope) else {
        return Ok(covers_goog_scope(&normalize_scope(&stored_scope)));
    };
    if granted != stored_scope {
        let mut db = state.db_pool.get().await.context("acquire db")?;
        diesel::update(
            google_grant::table.filter(
                google_grant::user_id
                    .eq(user_id)
                    .and(google_grant::refresh_token.eq(&refresh_token)),
            ),
        )
        .set(google_grant::scope.eq(&granted))
        .execute(&mut db)
        .await
        .context("update goog grant scope")?;
    }
    Ok(covers_goog_scope(&granted))
}

// https://github.com/laggycomputer/pushflow
#[derive(Debug, Deserialize)]
struct GoogleExchangeResponse {
    access_token: Arc<str>,
    expires_in: u64,
    // usually absent after the first authorization unless consent was forced
    refresh_token: Option<Box<str>>,
    // we don't yet deal with time-based access
    // https://developers.google.com/identity/protocols/oauth2/web-server#time-based-access
    // refresh_token_expires_in: u64,
    scope: Option<Box<str>>,
    // always Bearer, for now (https://developers.google.com/identity/protocols/oauth2/web-server)
    // token_type: Box<str>,
}

async fn start_session(
    state: &AppState,
    cookies: &tower_cookies::Cookies,
    uri: &axum::http::Uri,
    userinfo: GoogleUserInfo,
    tokens: GoogleExchangeResponse,
    got_tokens_at: chrono::DateTime<chrono::Utc>,
    scope: Arc<str>,
) -> anyhow::Result<Arc<Session>> {
    let session_id = uuid::Uuid::new_v4();
    let session = Arc::new(Session {
        user_id: userinfo.user_id(),
        email: userinfo.email,
        email_verified: userinfo.verified_email,
        name: userinfo.name,
        given_name: userinfo.given_name,
        family_name: userinfo.family_name,
        picture: userinfo.picture,
        locale: userinfo.locale,
        scope,
        google_access_token: Some(tokens.access_token),
        has_google_grant: true,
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
    Ok(session)
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum GoogQuery {
    Error {
        error: Box<str>,
        error_description: Option<Box<str>>,
        state: Option<uuid::Uuid>,
    },
    Ok {
        code: Box<str>,
        state: uuid::Uuid,
    },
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
        GoogQuery::Error {
            error,
            error_description,
            state: query_state,
        } => {
            if let Some(query_state) = query_state
                && state.standalone_goog_states.contains_key(&query_state)
            {
                if take_standalone_cookie(&state, &cookies, query_state) {
                    state.standalone_goog_states.invalidate(&query_state).await;
                    return Ok(found_redirect("/sign-in/?error=goog")?);
                }
                return Err(anyhow::anyhow!(EXTREMELY_LOUD_INCORRECT_BUZZER))
                    .with_status_code(StatusCode::BAD_REQUEST);
            }

            if let Some(query_state) = query_state
                && let Some(backing_state) = state.backing_oauth_states.remove(&query_state).await
            {
                return Ok(redirect_error(
                    Cow::Borrowed(&backing_state.redirect_uri),
                    &error,
                    error_description.as_deref(),
                    backing_state.state.as_deref(),
                )?);
            }
            return Ok(redirect_error_response(
                StatusCode::BAD_REQUEST,
                &format!("google oauth died: {error}"),
            ));
        }
    };

    let standalone = state.standalone_goog_states.contains_key(&query_state);
    if standalone && !take_standalone_cookie(&state, &cookies, query_state) {
        return Err(anyhow::anyhow!(EXTREMELY_LOUD_INCORRECT_BUZZER))
            .with_status_code(StatusCode::BAD_REQUEST);
    }

    let got_tokens_at = chrono::Utc::now();

    // https://developers.google.com/identity/openid-connect/openid-connect#exchangecode
    let tokens = match state
        .http
        .post("https://oauth2.googleapis.com/token")
        .form(&[
            // silently enforces that state has to be in this format, not any UUID, which is fine
            ("code", &*query_code),
            ("client_id", &state.google_client_id),
            ("client_secret", &state.google_client_secret),
            ("redirect_uri", &redirect_url_from_goog(&state)),
            ("grant_type", "authorization_code"),
        ])
        .send()
        .await
    {
        Ok(response) if let Ok(_) = response.error_for_status_ref() => {
            response.json::<GoogleExchangeResponse>().await.ok()
        }
        _ => None,
    };

    if standalone {
        let consent_for = state
            .standalone_goog_states
            .remove(&query_state)
            .await
            .context(EXTREMELY_LOUD_INCORRECT_BUZZER)
            .with_status_code(StatusCode::BAD_REQUEST)?;

        let Some(tokens) = tokens else {
            return Ok(found_redirect("/sign-in/?error=goog")?);
        };
        let Ok(userinfo) = fetch_userinfo(&state.http, &tokens.access_token).await else {
            return Ok(found_redirect("/sign-in/?error=goog")?);
        };
        if consent_for.as_ref().is_some_and(|id| *id != userinfo.id) {
            return Ok(found_redirect("/sign-in/?error=goog")?);
        }

        let mut db = state.db_pool.get().await.context("acquire db")?;
        if !standalone_email_allowed(&mut db, &userinfo.email).await? {
            return Ok(found_redirect("/sign-in/?error=denied")?);
        }

        match ensure_grant(
            &state,
            db,
            &userinfo.user_id(),
            tokens.refresh_token.as_deref(),
            tokens.scope.as_deref(),
        )
        .await
        {
            Ok(true) => {}
            Ok(false) if consent_for.is_none() => {
                let retry_id = uuid::Uuid::new_v4();
                let url = goog_authorize_url(&state, retry_id, Some(&userinfo.id))?;
                state
                    .standalone_goog_states
                    .insert(retry_id, Some(userinfo.id))
                    .await;
                cookies.add(standalone_goog_cookie(
                    &state,
                    SimpleUuidBuf::from(retry_id).as_ref().to_owned(),
                ));
                return Ok(found_redirect(String::from(url))?);
            }
            Ok(false) | Err(_) => return Ok(found_redirect("/sign-in/?error=goog")?),
        }

        start_session(
            &state,
            &cookies,
            &uri,
            userinfo,
            tokens,
            got_tokens_at,
            Arc::from(GOOG_SCOPE),
        )
        .await?;
        return Ok(found_redirect("/")?);
    }

    // don't reorder this earlier; make sure google agrees this is valid
    // before we destroy our own data
    let Some(tokens) = tokens else {
        if let Some(backing_state) = state.backing_oauth_states.get(&query_state).await {
            return Ok(redirect_error(
                Cow::Borrowed(&backing_state.redirect_uri),
                "server_error",
                Some("goog token exchange failed"),
                backing_state.state.as_deref(),
            )?);
        }
        return Err(anyhow::anyhow!("goog token exchange failed"))
            .with_status_code(StatusCode::BAD_REQUEST);
    };

    let mut backing_state = state
        .backing_oauth_states
        .remove(&query_state)
        .await
        .context(EXTREMELY_LOUD_INCORRECT_BUZZER)
        .with_status_code(StatusCode::BAD_REQUEST)?;

    // surely the token has not expired already?
    let Ok(userinfo) = fetch_userinfo(&state.http, &tokens.access_token).await else {
        return Ok(redirect_error(
            Cow::Borrowed(&backing_state.redirect_uri),
            "server_error",
            Some("goog userinfo lookup failed"),
            backing_state.state.as_deref(),
        )?);
    };

    if backing_state
        .goog_consent_for
        .as_ref()
        .is_some_and(|id| *id != userinfo.id)
    {
        return Ok(redirect_error(
            Cow::Borrowed(&backing_state.redirect_uri),
            "access_denied",
            Some("goog account changed during consent"),
            backing_state.state.as_deref(),
        )?);
    }

    let mut db = state.db_pool.get().await.context("acquire db")?;

    // goog users have no local account row; the client's whitelist is the only gate
    if !oauth_email_allowed(&mut db, &backing_state.client_id, &userinfo.email).await? {
        return Ok(redirect_error(
            Cow::Borrowed(&backing_state.redirect_uri),
            "access_denied",
            Some("you aren't allowed here"),
            backing_state.state.as_deref(),
        )?);
    }
    match ensure_grant(
        &state,
        db,
        &userinfo.user_id(),
        tokens.refresh_token.as_deref(),
        tokens.scope.as_deref(),
    )
    .await
    {
        Ok(true) => {}
        // goog_consent_for limits this to one extra round trip
        Ok(false) if backing_state.goog_consent_for.is_none() => {
            let retry_id = uuid::Uuid::new_v4();
            let url = goog_authorize_url(&state, retry_id, Some(&userinfo.id))?;
            backing_state.goog_consent_for = Some(userinfo.id);
            state
                .backing_oauth_states
                .insert(retry_id, backing_state)
                .await;
            return Ok(found_redirect(String::from(url))?);
        }
        Ok(false) | Err(_) => {
            return Ok(redirect_error(
                Cow::Borrowed(&backing_state.redirect_uri),
                "server_error",
                Some("goog refresh token unavailable"),
                backing_state.state.as_deref(),
            )?);
        }
    }

    let session = start_session(
        &state,
        &cookies,
        &uri,
        userinfo,
        tokens,
        got_tokens_at,
        backing_state.scope,
    )
    .await?;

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

    let mut redirect_url = (*backing_state.redirect_uri).clone();
    {
        let mut query_pairs = redirect_url.query_pairs_mut();
        query_pairs.append_pair("code", SimpleUuidBuf::from(auth_code_id).as_ref());
        if let Some(passed_state) = backing_state.state {
            query_pairs.append_pair("state", &passed_state);
        }
    }
    Ok(found_redirect(String::from(redirect_url))?)
}

fn redirect_error_response(status: StatusCode, message: &str) -> Response<axum::body::Body> {
    use axum::response::IntoResponse as _;
    (status, message.to_owned()).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exchange_accepts_missing_refresh_token() {
        let tokens: GoogleExchangeResponse =
            serde_json::from_str(r#"{"access_token":"a","expires_in":3600}"#).unwrap();
        assert_eq!(tokens.refresh_token, None);
    }

    #[test]
    fn only_invalid_grant_rejects_a_grant() {
        let invalid = br#"{"error":"invalid_grant","error_description":"expired"}"#;
        assert!(is_invalid_grant(StatusCode::BAD_REQUEST, invalid));
        assert!(!is_invalid_grant(StatusCode::SERVICE_UNAVAILABLE, invalid));
        assert!(!is_invalid_grant(
            StatusCode::UNAUTHORIZED,
            br#"{"error":"invalid_client"}"#
        ));
        assert!(!is_invalid_grant(StatusCode::BAD_REQUEST, b"<html>"));
    }

    #[test]
    fn granted_scopes_are_normalized() {
        let scope = normalize_scope(
            "https://www.googleapis.com/auth/userinfo.profile openid email \
             https://www.googleapis.com/auth/userinfo.email",
        );
        assert_eq!(scope, "email openid profile");
        assert!(covers_goog_scope(&scope));
        assert!(!covers_goog_scope(&normalize_scope("openid email")));
    }
}
