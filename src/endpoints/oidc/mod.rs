use crate::AppState;
use crate::db::schema::group_whitelist;
use anyhow::Context as _;
use axum::Router;
use axum::routing::get;
use axum::routing::post;
use diesel::BoolExpressionMethods as _;
use diesel::ExpressionMethods as _;
use diesel::QueryDsl as _;
use diesel_async::AsyncPgConnection;
use diesel_async::RunQueryDsl as _;

mod authorize;
mod jwks;
// mounted in main
mod login;
pub(crate) mod openid_config;
mod token;
mod userinfo;

pub(super) struct ClientDef {
    pub redirect_uris: &'static [&'static str],
    // empty means no whitelist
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
pub(super) static CLIENTS: phf::Map<&'static str, ClientDef> = phf::phf_map! {
    "https://open.spotify.com/track/1uB20TujpjHQZpFRxsbnI7" => ClientDef {
        redirect_uris: &[
            "https://paste.laggy.computer/api/auth/callback/laggy.computer",
            "http://localhost:4321/api/auth/callback/laggy.computer",
        ],
        groups: distinct_groups(&["paste"]),
    },
    "https://open.spotify.com/track/12Be8mPRqoT9lk44WQv6uB" => ClientDef {
        redirect_uris: &[
            "https://files.laggy.computer/apps/user_oidc/code",
        ],
        groups: distinct_groups(&["nextcloud"]),
    }
};

pub(crate) fn get_client_groups(client_id: &str) -> &'static [&'static str] {
    CLIENTS.get(client_id).map_or(&[], |client| client.groups)
}

fn client_redirect_ok(client_id: &str, redirect_url: &str) -> bool {
    CLIENTS
        .get(client_id)
        .is_some_and(|client| client.redirect_uris.contains(&redirect_url))
}

pub(super) async fn oauth_email_allowed(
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

pub(super) fn any_client_allows<G>(groups: &[G]) -> bool
where
    G: AsRef<str>,
{
    CLIENTS.values().any(|client| {
        client
            .groups
            .iter()
            .all(|needed| groups.iter().any(|group| group.as_ref() == *needed))
    })
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/jwks.json", get(jwks::get))
        .route("/authorize", get(authorize::get))
        .route("/token", post(token::post))
        .route("/userinfo", get(userinfo::get))
        .nest("/login", login::router())
}
