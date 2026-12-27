use crate::AppState;
use crate::EXTREMELY_LOUD_INCORRECT_BUZZER;
use crate::db::schema::group_whitelist;
use crate::endpoints::callback::goog;
use crate::endpoints::redirect_error;
use crate::model::AuthCode;
use crate::model::BackingOauthState;
use crate::model::SESSION_COOKIE_NAME;
use crate::model::Session;
use crate::model::SimpleUuidBuf;
use anyhow::Context as _;
use axum::extract::Query;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse as _;
use axum::response::Response;
use diesel::BoolExpressionMethods as _;
use diesel::ExpressionMethods as _;
use diesel::QueryDsl as _;
use diesel_async::AsyncPgConnection;
use diesel_async::RunQueryDsl as _;
use serde::Deserialize;
use std::collections::HashSet;
use std::sync::Arc;

pub struct ClientDef {
    pub redirect_uris: &'static [&'static str],
    pub groups: &'static [&'static str],
}

// can this be stable someday
const fn str_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }

    let mut i = 0;
    while i < left.len() {
        if left[i] != right[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn groups_are_distinct(groups: &[&str]) -> bool {
    let mut i = 0;
    while i < groups.len() {
        let mut j = i + 1;
        while j < groups.len() {
            if str_eq(groups[i], groups[j]) {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

const fn distinct_groups(groups: &'static [&'static str]) -> &'static [&'static str] {
    assert!(groups_are_distinct(groups), "groups must be distinct");
    groups
}

// clients are mutually independent, for now
pub static CLIENTS: phf::Map<&'static str, ClientDef> = phf::phf_map! {
    "https://open.spotify.com/track/1uB20TujpjHQZpFRxsbnI7" => ClientDef {
        redirect_uris: &[
            "https://paste.laggy.computer/api/auth/callback/laggy.computer",
            "http://localhost:4321/api/auth/callback/laggy.computer",
        ],
        groups: distinct_groups(&["paste"]),
    },
    // old files service is offline
    // "https://open.spotify.com/track/2xtP8RNbo2BEMzLX7tK7aq" => ClientDef {
    //     redirect_uris: &[
    //         "http://localhost:4126/auth/cb",
    //         "https://files.laggy.computer/auth/cb",
    //     ],
    //     groups: distinct_groups(&[]),
    // },
    // beetroot has this hidden
    // "https://open.spotify.com/track/1VLZs2A4GUrd8jCZJRiTzb" => ClientDef {
    //     redirect_uris: &[
    //         "http://localhost:8787/api/login/oauth/cb",
    //         "https://beetroot.farm/api/login/oauth/cb",
    //     ],
    //     groups: distinct_groups(&[]),
    // },
    "https://open.spotify.com/track/12Be8mPRqoT9lk44WQv6uB" => ClientDef {
        redirect_uris: &[
            "https://files.laggy.computer/apps/user_oidc/code",
        ],
        groups: distinct_groups(&["nextcloud"]),
    }
};

fn client_redirect_ok(client_id: &str, redirect_url: &str) -> bool {
    CLIENTS
        .get(client_id)
        .is_some_and(|client| client.redirect_uris.contains(&redirect_url))
}

pub(crate) async fn client_email_allowed(
    db: &mut AsyncPgConnection,
    client_id: &str,
    email: &str,
) -> anyhow::Result<bool> {
    let Some(client) = CLIENTS.get(client_id) else {
        return Ok(false);
    };
    if client.groups.is_empty() {
        return Ok(true);
    }

    let matched = group_whitelist::table
        .filter(
            group_whitelist::group_
                .eq_any(client.groups)
                .and(group_whitelist::email.eq(email)),
        )
        .count()
        .get_result::<i64>(db)
        .await
        .context("check whitelist")?;

    #[expect(
        clippy::unwrap_used,
        reason = "if you have this many groups you are insane"
    )]
    Ok(matched == i64::try_from(client.groups.len()).unwrap())
}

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

pub fn found_redirect(location: &str) -> Response {
    #[expect(
        clippy::unwrap_used,
        reason = "we didn't poison this builder, but checking can't hurt (instead of unwrap_unchecked)"
    )]
    Response::builder()
        .header(
            axum::http::header::LOCATION,
            // safety: url crate enforces no NUL
            unsafe { axum::http::HeaderValue::from_str(location).unwrap_unchecked() },
        )
        .status(StatusCode::FOUND)
        .body(axum::body::Body::empty())
        .unwrap()
}

#[axum_macros::debug_handler]
pub(crate) async fn get(
    State(state): State<AppState>,
    cookies: tower_cookies::Cookies,
    Query(mut query): Query<AuthorizeQuery>,
) -> crate::Result<Response<axum::body::Body>> {
    if !client_redirect_ok(&query.client_id, query.redirect_uri.as_str()) {
        return Ok((StatusCode::BAD_REQUEST, EXTREMELY_LOUD_INCORRECT_BUZZER).into_response());
    }

    if &*query.response_type != "code" {
        return Ok(redirect_error(
            &query.redirect_uri,
            "unsupported_response_type",
            Some(EXTREMELY_LOUD_INCORRECT_BUZZER),
            query.state.as_deref(),
        ));
    }

    if &*query.code_challenge_method != "S256" {
        return Ok(redirect_error(
            &query.redirect_uri,
            "invalid_request",
            Some(EXTREMELY_LOUD_INCORRECT_BUZZER),
            query.state.as_deref(),
        ));
    }

    let sess_id = cookies
        .get(SESSION_COOKIE_NAME)
        .map(|c| c.value().parse::<uuid::Uuid>());

    if let Some(Ok(sess_id)) = sess_id
        && let Some(sess_state) = state.sessions.get(&sess_id).await
        && query.prompt != Some(PromptType::Consent)
        && {
            let session_scopes = sess_state.scope.split(' ').collect::<HashSet<&str>>();
            query.scope.split(' ').all(|s| session_scopes.contains(s))
        }
    {
        // TODO: check client_email_allowed, check passkey_whitelist row exists, check verified

        let auth_code = uuid::Uuid::new_v4();

        state
            .auth_codes
            .insert(
                auth_code,
                Arc::new(AuthCode {
                    session: Arc::new(Session {
                        scope: query.scope,
                        ..(*sess_state).clone()
                    }),
                    client_id: query.client_id.clone(),
                    redirect_uri: query.redirect_uri.clone(),
                    nonce: query.nonce.clone(),
                    code_challenge: query.code_challenge.clone(),
                }),
            )
            .await;

        let ret = Arc::make_mut(&mut query.redirect_uri);
        {
            let mut query_pairs = ret.query_pairs_mut();
            query_pairs.append_pair("code", SimpleUuidBuf::from(auth_code).as_ref());
            if let Some(ref state) = query.state {
                query_pairs.append_pair("state", state);
            }
        }

        return Ok(found_redirect(ret.as_str()));
    }

    if query.prompt == Some(PromptType::None) {
        let ret = Arc::make_mut(&mut query.redirect_uri);
        {
            let mut query_pairs = ret.query_pairs_mut();
            query_pairs.append_pair("error", "login_required");
            if let Some(ref state) = query.state {
                query_pairs.append_pair("state", state);
            }
        }

        return Ok(found_redirect(ret.as_str()));
    }

    let mut url = url::Url::parse("https://accounts.google.com/o/oauth2/v2/auth")
        .context("parse base goog oauth url")?;

    let state_id = {
        let backing_state = BackingOauthState {
            client_id: query.client_id,
            redirect_uri: query.redirect_uri,
            state: query.state,
            code_challenge: query.code_challenge,
            nonce: query.nonce,
            scope: query.scope.clone(),
        };
        let id = uuid::Uuid::new_v4();
        state.backing_oauth_states.insert(id, backing_state).await;
        id.to_string()
    };
    {
        let mut query_pairs = url.query_pairs_mut();
        query_pairs.append_pair("client_id", &state.google_client_id);
        query_pairs.append_pair("redirect_uri", &goog::redirect_url(&state));
        query_pairs.append_pair("response_type", "code");
        query_pairs.append_pair("scope", &query.scope);
        query_pairs.append_pair("access_type", "offline");
        query_pairs.append_pair("state", &state_id);
        query_pairs.append_pair("prompt", "consent");
        query_pairs.append_pair("hl", "en-GB");
    }

    Ok(found_redirect(url.as_str()))
    // TODO: interactive page here, do not go straight to google
}
