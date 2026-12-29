use crate::AppState;
use crate::EXTREMELY_LOUD_INCORRECT_BUZZER;
use crate::endpoints::authorize::client_email_allowed;
use crate::endpoints::authorize::standalone_email_allowed;
use crate::endpoints::found_redirect;
use crate::endpoints::redirect_error;
use crate::model::AuthCode;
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
use serde::Deserialize;
use std::borrow::Cow;
use std::sync::Arc;
use tower_cookies::Cookie;

pub(crate) fn redirect_url_from_goog(state: &AppState) -> String {
    format!("{}/oauth/cb/goog", state.issuer)
}

pub(crate) fn goog_authorize_url(
    state: &AppState,
    scope: &str,
    state_id: uuid::Uuid,
) -> anyhow::Result<String> {
    let mut url = url::Url::parse("https://accounts.google.com/o/oauth2/v2/auth")
        .context("parse base goog oauth url")?;
    {
        let mut query_pairs = url.query_pairs_mut();
        query_pairs.append_pair("client_id", &state.google_client_id);
        query_pairs.append_pair("redirect_uri", &redirect_url_from_goog(state));
        query_pairs.append_pair("response_type", "code");
        query_pairs.append_pair("scope", scope);
        query_pairs.append_pair("access_type", "offline");
        query_pairs.append_pair("state", SimpleUuidBuf::from(state_id).as_ref());
        query_pairs.append_pair("prompt", "consent");
        query_pairs.append_pair("hl", "en-GB");
    }
    Ok(String::from(url))
}

// matches the scopes advertised in discovery, so a later oauth client can reuse the session
pub(crate) const STANDALONE_SCOPE: &str = "openid email profile";
const STANDALONE_GOOG_COOKIE_NAME: &str = "goog_state";

/// ties a standalone goog state to the browser that started it
pub(crate) fn standalone_goog_cookie(state: &AppState, value: String) -> Cookie<'static> {
    let mut cookie = Cookie::new(STANDALONE_GOOG_COOKIE_NAME, value);
    cookie.set_http_only(true);
    cookie.set_path("/oauth/cb/goog");
    // lax still rides along on the top-level redirect back from goog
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
    let bound = cookies
        .get(STANDALONE_GOOG_COOKIE_NAME)
        .is_some_and(|c| c.value().parse::<uuid::Uuid>() == Ok(query_state));
    if bound {
        cookies.remove(standalone_goog_cookie(state, String::new()));
    }
    bound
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

/// both the oauth and standalone flows create sessions here, sharing storage and cookie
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
                    return Ok(found_redirect("/account/signin/?error=goog")?);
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
        state
            .standalone_goog_states
            .remove(&query_state)
            .await
            .context(EXTREMELY_LOUD_INCORRECT_BUZZER)
            .with_status_code(StatusCode::BAD_REQUEST)?;

        let Some(tokens) = tokens else {
            return Ok(found_redirect("/account/signin/?error=goog")?);
        };
        let Ok(userinfo) = fetch_userinfo(&state.http, &tokens.access_token).await else {
            return Ok(found_redirect("/account/signin/?error=goog")?);
        };

        let mut db = state.db_pool.get().await.context("acquire db")?;
        if !standalone_email_allowed(&mut db, &userinfo.email).await? {
            return Ok(found_redirect("/account/signin/?error=denied")?);
        }
        drop(db);

        start_session(
            &state,
            &cookies,
            &uri,
            userinfo,
            tokens,
            got_tokens_at,
            Arc::from(STANDALONE_SCOPE),
        )
        .await?;
        return Ok(found_redirect("/account/")?);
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

    let backing_state = state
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

    let mut db = state.db_pool.get().await.context("acquire db")?;

    // goog users have no local account row; the client's whitelist is the only gate
    if !client_email_allowed(&mut db, &backing_state.client_id, &userinfo.email).await? {
        return Ok(redirect_error(
            Cow::Borrowed(&backing_state.redirect_uri),
            "access_denied",
            Some("you aren't allowed here"),
            backing_state.state.as_deref(),
        )?);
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
