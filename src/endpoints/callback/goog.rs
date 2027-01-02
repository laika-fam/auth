use crate::AppState;
use crate::EXTREMELY_LOUD_INCORRECT_BUZZER;
use crate::PooledAsyncPgConnection;
use crate::db::find_or_create_user;
use crate::db::schema::google_grant;
use crate::db::schema::user_;
use crate::endpoints::NOT_WHITELISTED;
use crate::endpoints::callback::standalone_email_allowed;
use crate::endpoints::cookie::BrowserId;
use crate::endpoints::cookie::GoogState;
use crate::endpoints::cookie::SessionCookie;
use crate::endpoints::cookie::UuidInCookie;
use crate::endpoints::oidc::oauth_email_allowed;
use crate::endpoints::response::found_redirect;
use crate::endpoints::response::redirect_error;
use crate::model::AccountProvenance;
use crate::model::AuthCode;
use crate::model::BackingOauthState;
use crate::model::Session;
use crate::model::SimpleUuidBuf;
use crate::model::UserId;
use crate::model::get_standalone_goog_state;
use crate::model::take_standalone_goog_state;
use anyhow::Context as _;
use axum::Json;
use axum::extract::Query;
use axum::extract::State;
use axum::http::Response;
use axum::http::StatusCode;
use axum_extra::extract::PrivateCookieJar;
use core::ops::Add as _;
use diesel::BoolExpressionMethods as _;
use diesel::ExpressionMethods as _;
use diesel::Insertable;
use diesel::OptionalExtension as _;
use diesel::QueryDsl as _;
use diesel_async::RunQueryDsl as _;
use serde::Deserialize;
use std::borrow::Cow;
use std::sync::Arc;

const CALLBACK_FROM_GOOG_PATH: &str = "/oauth/cb/goog";

pub(crate) fn redirect_url_from_goog(state: &AppState) -> url::Url {
    #[expect(clippy::unwrap_used, reason = "valid by inspection")]
    state.issuer.join(CALLBACK_FROM_GOOG_PATH).unwrap()
}

// every account shares one grant across clients, so google is always asked for the same scopes
// matches the scopes advertised in discovery, so a later oauth client can reuse the session
const GOOG_SCOPE: &str = "openid email profile";

pub(crate) fn goog_authorize_url(
    state: &AppState,
    state_id: uuid::Uuid,
    want_more_grants_on: Option<&str>,
) -> url::Url {
    #[expect(clippy::expect_used, reason = "stupid if wrong")]
    let mut url = url::Url::parse("https://accounts.google.com/o/oauth2/v2/auth")
        .expect("google url is valid");

    {
        let mut query_pairs = url.query_pairs_mut();
        query_pairs.append_pair("client_id", &state.google_client_id);
        query_pairs.append_pair("redirect_uri", redirect_url_from_goog(state).as_str());
        query_pairs.append_pair("response_type", "code");
        query_pairs.append_pair("scope", GOOG_SCOPE);
        query_pairs.append_pair("access_type", "offline");
        query_pairs.append_pair("state", SimpleUuidBuf::from(state_id).as_ref());
        if let Some(goog_id) = want_more_grants_on {
            query_pairs.append_pair("prompt", "consent");
            query_pairs.append_pair("login_hint", goog_id);
        } else {
            query_pairs.append_pair("prompt", "select_account");
        }
        query_pairs.append_pair("hl", "en-GB");
    }

    url
}

#[derive(Debug, Deserialize)]
pub(crate) struct GoogleUserInfo {
    pub id: Box<str>,
    pub email: Box<str>,
    #[serde(default)]
    pub verified_email: bool,
    pub name: Box<str>,
    pub given_name: Option<Box<str>>,
    pub family_name: Option<Box<str>>,
    pub picture: Option<Box<str>>,
    pub locale: Option<Box<str>>,
}

fn non_blank(name: Option<&str>) -> Option<&str> {
    name.map(str::trim).filter(|name| !name.is_empty())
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
    pub access_token: Box<str>,
    pub expires_in: u64,
    pub scope: Option<Box<str>>,
}

async fn refresh_grant(
    state: &AppState,
    refresh_token: &str,
) -> anyhow::Result<Option<GoogleRefreshResponse>> {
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
        .context("send goog refresh request")?;

    let status = response.status();
    if status.is_success() {
        let refreshed = response
            .json::<GoogleRefreshResponse>()
            .await
            .context("parse goog refresh response")?;
        return Ok(Some(refreshed));
    }

    #[derive(Debug, Deserialize)]
    struct GoogleError {
        error: Box<str>,
    }
    if status.is_client_error()
        && response
            .json::<GoogleError>()
            .await
            .is_ok_and(|body| &*body.error == "invalid_grant")
    {
        return Ok(None);
    }

    anyhow::bail!("goog refresh request failed with status {status}")
}

pub(crate) async fn refresh_stored_grant(
    state: &AppState,
    user_id: uuid::Uuid,
    refresh_token: &str,
) -> anyhow::Result<Option<GoogleRefreshResponse>> {
    let refreshed = refresh_grant(state, refresh_token).await?;
    if refreshed.is_none() {
        let mut db = state.db_pool.get().await?;

        diesel::update(
            google_grant::table.filter(
                google_grant::user_id
                    .eq(user_id)
                    .and(google_grant::refresh_token.eq(refresh_token)),
            ),
        )
        .set(google_grant::refresh_token.eq(None::<&str>))
        .execute(&mut db)
        .await?;
    }
    Ok(refreshed)
}

fn normalize_scopes(scopes: &str) -> String {
    let mut scopes = scopes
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

async fn ensure_grant(
    state: &AppState,
    mut db: PooledAsyncPgConnection,
    user_id: uuid::Uuid,
    issued_token: Option<&str>,
    issued_scope: Option<&str>,
) -> anyhow::Result<bool> {
    if let Some(refresh_token) = issued_token {
        let scope = normalize_scopes(issued_scope.unwrap_or(GOOG_SCOPE));
        if !covers_goog_scope(&scope) {
            return Ok(false);
        }

        #[derive(Debug, Insertable)]
        #[diesel(table_name = google_grant)]
        struct GoogleGrantInsert<'o> {
            user_id: uuid::Uuid,
            refresh_token: &'o str,
            scope: &'o str,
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

    let Some(refreshed) = refresh_stored_grant(state, user_id, &refresh_token)
        .await
        // don't get more tokens; goog might kill old ones
        .context("goog get new refresh token")?
    else {
        return Ok(false);
    };

    let Some(granted) = refreshed.scope.as_deref().map(normalize_scopes) else {
        return Ok(covers_goog_scope(&normalize_scopes(&stored_scope)));
    };
    if granted != stored_scope {
        let mut db = state.db_pool.get().await.context("db down?")?;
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
    access_token: Box<str>,
    expires_in: u64,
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
    cookies: PrivateCookieJar,
    user_id: UserId,
    userinfo: GoogleUserInfo,
    tokens: GoogleExchangeResponse,
    got_tokens_at: time::UtcDateTime,
    scope: Box<str>,
) -> (anyhow::Result<Session>, PrivateCookieJar) {
    let (browser_id, mut cookies) = BrowserId::get_or_create(state, cookies);

    let session_id = uuid::Uuid::new_v4();
    let session = Session {
        user_id,
        browser_id,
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
            got_tokens_at.add(time::Duration::new(tokens.expires_in.cast_signed(), 0)),
        ),
    };
    let session_result = async {
        let mut db = state.db_pool.get().await.context("db down?")?;
        session
            .insert(&mut db, session_id, state.session_ttl)
            .await?;
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = session_result {
        return (Err(e), cookies);
    }

    let mut cookie = UuidInCookie::<SessionCookie>::make(state, session_id);
    cookie.set_expires(time::OffsetDateTime::now_utc().add(state.session_ttl));

    cookies = cookies.add(cookie);
    (Ok(session), cookies)
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum GoogResponse {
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

const STANDALONE_GOOG_FAILED_URL: &str = "/sign-in?error=goog";

#[derive(Debug, Clone)]
enum CallbackFlow {
    Standalone { reconsent_for: Option<Arc<str>> },
    Oauth(BackingOauthState),
}

impl CallbackFlow {
    async fn peek(state: &AppState, id: &uuid::Uuid) -> anyhow::Result<Option<Self>> {
        let mut db = state.db_pool.get().await.context("db down?")?;
        if let Some(reconsent_for) = get_standalone_goog_state(&mut db, *id).await? {
            return Ok(Some(Self::Standalone { reconsent_for }));
        }
        Ok(BackingOauthState::get(&mut db, *id).await?.map(Self::Oauth))
    }

    async fn consume(&self, state: &AppState, id: &uuid::Uuid) -> anyhow::Result<Option<Self>> {
        let mut db = state.db_pool.get().await.context("db down?")?;
        match self {
            Self::Standalone { .. } => Ok(take_standalone_goog_state(&mut db, *id)
                .await?
                .map(|reconsent_for| Self::Standalone { reconsent_for })),
            Self::Oauth(_) => Ok(BackingOauthState::take(&mut db, *id)
                .await?
                .map(Self::Oauth)),
        }
    }

    fn browser_matches(&self, state: &AppState, cookies: &PrivateCookieJar) -> bool {
        match self {
            // standalone flows are bound by the goog_state cookie instead
            Self::Standalone { .. } => true,
            Self::Oauth(backing_state) => {
                UuidInCookie::<BrowserId>::from_jar(state, cookies).value
                    == Some(backing_state.browser_id)
            }
        }
    }

    fn reconsent_for(&self) -> Option<&str> {
        match self {
            Self::Standalone { reconsent_for } => reconsent_for.as_deref(),
            Self::Oauth(backing_state) => backing_state.reconsent_for.as_deref(),
        }
    }

    fn reject(
        &self,
        error: &str,
        description: Option<&str>,
        standalone_page: &'static str,
        cookies: PrivateCookieJar,
    ) -> Response<axum::body::Body> {
        match self {
            Self::Standalone { .. } => found_redirect(standalone_page, Some(cookies)),
            Self::Oauth(backing_state) => redirect_error(
                Cow::Borrowed(&backing_state.redirect_uri),
                error,
                description,
                backing_state.state.as_deref(),
                cookies,
            ),
        }
    }
}

fn redirect_error_response(
    status: StatusCode,
    message: &str,
    cookies: PrivateCookieJar,
) -> Response<axum::body::Body> {
    use axum::response::IntoResponse as _;
    (status, cookies, axum::body::Body::new(message.to_owned())).into_response()
}

fn invalid_state(cookies: PrivateCookieJar) -> Response<axum::body::Body> {
    use axum::response::IntoResponse as _;
    (
        StatusCode::BAD_REQUEST,
        cookies,
        Json(serde_json::json!({
            "message": EXTREMELY_LOUD_INCORRECT_BUZZER,
        })),
    )
        .into_response()
}

async fn finish_callback(
    state: &AppState,
    cookies: PrivateCookieJar,
    query: GoogResponse,
    flow: Option<CallbackFlow>,
) -> Result<Response<axum::body::Body>, (anyhow::Error, Box<PrivateCookieJar>)> {
    let standalone = matches!(flow, Some(CallbackFlow::Standalone { .. }));

    let (query_code, query_state) = match query {
        GoogResponse::Ok { code, state } => (code, state),
        GoogResponse::Error {
            error,
            error_description,
            state: query_state,
        } => {
            let (Some(query_state), Some(flow)) = (query_state, flow) else {
                return Ok(redirect_error_response(
                    StatusCode::BAD_REQUEST,
                    &format!("google oauth died: {error}"),
                    cookies,
                ));
            };
            if !flow.browser_matches(state, &cookies) {
                return Ok(invalid_state(cookies));
            }
            let (took, cookies) = GoogState::take_if_matches(state, cookies, query_state);
            if standalone && !took {
                return Ok(invalid_state(cookies));
            }
            flow.consume(state, &query_state)
                .await
                .map_err(|e| (e, Box::new(cookies.clone())))?;
            return Ok(flow.reject(
                &error,
                error_description.as_deref(),
                STANDALONE_GOOG_FAILED_URL,
                cookies,
            ));
        }
    };

    let Some(flow) = flow else {
        return Ok(invalid_state(cookies));
    };
    if !flow.browser_matches(state, &cookies) {
        return Ok(invalid_state(cookies));
    }

    let mut cookies = if standalone {
        let (took, cookies) = GoogState::take_if_matches(state, cookies, query_state);
        if !took {
            return Ok(invalid_state(cookies));
        }
        // the cookie is gone now, so this attempt is spent either way
        if flow
            .consume(state, &query_state)
            .await
            .map_err(|e| (e, Box::new(cookies.clone())))?
            .is_none()
        {
            return Ok(invalid_state(cookies));
        }
        // have to move this back out
        cookies
    } else {
        cookies
    };

    let got_tokens_at = time::UtcDateTime::now();

    // https://developers.google.com/identity/openid-connect/openid-connect#exchangecode
    let resp = match state
        .http
        .post("https://oauth2.googleapis.com/token")
        .form(&[
            // silently enforces that state has to be in this format, not any UUID, which is fine
            ("code", &*query_code),
            ("client_id", &state.google_client_id),
            ("client_secret", &state.google_client_secret),
            ("redirect_uri", redirect_url_from_goog(state).as_str()),
            ("grant_type", "authorization_code"),
        ])
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .context("goog token exchange failed")
    {
        Ok(r) => r,
        Err(e) => return Err((e, Box::new(cookies))),
    };
    let tokens = match resp
        .json::<GoogleExchangeResponse>()
        .await
        .context("parse goog token exchange")
    {
        Ok(t) => t,
        Err(e) => return Err((e, Box::new(cookies))),
    };

    // don't reorder this earlier; make sure google agrees this is valid
    // before we destroy our own data
    if !standalone
        && flow
            .consume(state, &query_state)
            .await
            .map_err(|e| (e, Box::new(cookies.clone())))?
            .is_none()
    {
        return Ok(invalid_state(cookies));
    }

    // surely the token has not expired already?
    let userinfo = match fetch_userinfo(&state.http, &tokens.access_token)
        .await
        .context("goog userinfo lookup failed")
    {
        Ok(u) => u,
        Err(e) => return Err((e, Box::new(cookies))),
    };

    let reconsent_for = flow.reconsent_for();
    if reconsent_for.is_some_and(|id| *id != *userinfo.id) {
        return Ok(flow.reject(
            "access_denied",
            Some("goog account changed during consent"),
            STANDALONE_GOOG_FAILED_URL,
            cookies,
        ));
    }

    let mut db = match state.db_pool.get().await.context("db down?") {
        Ok(d) => d,
        Err(e) => return Err((e, Box::new(cookies))),
    };

    let allowed = userinfo.verified_email && {
        match match &flow {
            CallbackFlow::Standalone { .. } => {
                standalone_email_allowed(&mut db, &userinfo.email).await
            }
            CallbackFlow::Oauth(backing_state) => {
                oauth_email_allowed(&mut db, &backing_state.client_id, &userinfo.email).await
            }
        } {
            Ok(allowed) => allowed,
            Err(e) => return Err((e, Box::new(cookies))),
        }
    };

    if !allowed {
        return Ok(flow.reject(
            "access_denied",
            Some(NOT_WHITELISTED),
            "/sign-in?error=denied",
            cookies,
        ));
    }
    let given_name = non_blank(userinfo.given_name.as_deref()).unwrap_or(userinfo.name.trim());
    let family_name = non_blank(userinfo.family_name.as_deref());
    let user_id = match find_or_create_user!(
        &mut db,
        AccountProvenance::Google,
        &userinfo.email,
        given_name,
        family_name,
        user_::id,
    )
    .await
    {
        Ok(id) => UserId(id),
        Err(e) => return Err((e, Box::new(cookies))),
    };

    if !match ensure_grant(
        state,
        db,
        user_id.0,
        tokens.refresh_token.as_deref(),
        tokens.scope.as_deref(),
    )
    .await
    .context("ensure goog grant")
    {
        Ok(e) => e,
        Err(e) => return Err((e, Box::new(cookies))),
    } {
        if reconsent_for.is_some() {
            return Ok(flow.reject(
                "access_denied",
                Some("goog access was not granted"),
                STANDALONE_GOOG_FAILED_URL,
                cookies,
            ));
        }
        let retry_id = uuid::Uuid::new_v4();
        let url = goog_authorize_url(state, retry_id, Some(&userinfo.id));
        let mut db = match state.db_pool.get().await.context("db down?") {
            Ok(d) => d,
            Err(e) => return Err((e, Box::new(cookies))),
        };
        match flow {
            CallbackFlow::Standalone { .. } => {
                if let Err(e) = crate::model::insert_standalone_goog_state(
                    &mut db,
                    retry_id,
                    Some(&userinfo.id),
                    state.backing_oauth_state_ttl,
                )
                .await
                {
                    return Err((e, Box::new(cookies)));
                }
                cookies = cookies.add(UuidInCookie::<GoogState>::make(state, retry_id));
            }
            CallbackFlow::Oauth(mut backing_state) => {
                backing_state.reconsent_for = Some(Arc::from(userinfo.id));
                let browser_id = backing_state.browser_id;
                if let Err(e) = backing_state
                    .insert(&mut db, retry_id, state.backing_oauth_state_ttl)
                    .await
                {
                    return Err((e, Box::new(cookies)));
                }
                // you get more ttl
                cookies = cookies.add(UuidInCookie::<BrowserId>::make(state, browser_id));
            }
        }
        drop(db);
        return Ok(found_redirect(String::from(url), Some(cookies)));
    }

    let scope = match &flow {
        CallbackFlow::Standalone { .. } => Box::from(GOOG_SCOPE),
        CallbackFlow::Oauth(backing_state) => Box::from(backing_state.scope.as_ref()),
    };
    let (session, cookies) = start_session(
        state,
        cookies,
        user_id,
        userinfo,
        tokens,
        got_tokens_at,
        scope,
    )
    .await;
    let session = match session {
        Ok(s) => s,
        Err(e) => return Err((e, Box::new(cookies))),
    };

    let CallbackFlow::Oauth(backing_state) = flow else {
        return Ok(found_redirect("/", Some(cookies)));
    };

    let auth_code_id = uuid::Uuid::new_v4();
    let mut db = match state.db_pool.get().await.context("db down?") {
        Ok(d) => d,
        Err(e) => return Err((e, Box::new(cookies))),
    };
    if let Err(e) = (AuthCode {
        session,
        client_id: backing_state.client_id.to_string().into_boxed_str(),
        redirect_uri: (*backing_state.redirect_uri).clone(),
        nonce: backing_state
            .nonce
            .as_deref()
            .map(|nonce| nonce.to_owned().into_boxed_str()),
        code_challenge: backing_state.code_challenge.to_string().into_boxed_str(),
    })
    .insert(&mut db, auth_code_id, state.auth_code_ttl)
    .await
    {
        return Err((e, Box::new(cookies)));
    }
    drop(db);

    let mut redirect_url = (*backing_state.redirect_uri).clone();
    {
        let mut query_pairs = redirect_url.query_pairs_mut();
        query_pairs.append_pair("code", SimpleUuidBuf::from(auth_code_id).as_ref());
        if let Some(passed_state) = backing_state.state {
            query_pairs.append_pair("state", &passed_state);
        }
    }
    Ok(found_redirect(String::from(redirect_url), Some(cookies)))
}

#[axum_macros::debug_handler]
pub(super) async fn get(
    State(state): State<AppState>,
    cookies: PrivateCookieJar,
    Query(query): Query<GoogResponse>,
) -> Response<axum::body::Body> {
    let query_state = match &query {
        GoogResponse::Ok { state, .. } => Some(*state),
        GoogResponse::Error { state, .. } => *state,
    };
    let flow = match &query_state {
        Some(id) => match CallbackFlow::peek(&state, id).await {
            Ok(flow) => flow,
            Err(err) => {
                eprintln!("goog callback error: {err:#}");
                return redirect_error_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "goog sign-in failed",
                    cookies,
                );
            }
        },
        None => None,
    };

    match finish_callback(&state, cookies, query, flow.clone()).await {
        Ok(p) => p,
        Err((err, cookies)) => {
            eprintln!("goog callback error: {err:#}");
            let message = "goog sign-in failed";
            match flow {
                Some(flow) => flow.reject(
                    "server_error",
                    Some(message),
                    STANDALONE_GOOG_FAILED_URL,
                    *cookies,
                ),
                None => {
                    redirect_error_response(StatusCode::INTERNAL_SERVER_ERROR, message, *cookies)
                }
            }
        }
    }
}
