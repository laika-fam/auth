//! who up authorizing they accounts

mod db;
mod endpoints;
mod model;
mod serde;

pub(crate) use endpoints::Result;

use crate::endpoints::account;
use crate::endpoints::authorize;
use crate::endpoints::callback;
use crate::endpoints::jwks;
use crate::endpoints::login;
use crate::endpoints::logout;
use crate::endpoints::openid_config;
use crate::endpoints::token;
use crate::endpoints::userinfo;
use crate::model::AccessToken;
use crate::model::AuthCode;
use crate::model::BackingOauthState;
use crate::model::Jwks;
use crate::model::Session;
use crate::model::ToFromAws as _;
use axum::Router;
use axum::routing::get;
use axum::routing::post;
use axum_extra::extract::cookie;
use core::fmt::Debug;
use core::net::Ipv6Addr;
use core::ops::Deref;
use core::str::FromStr;
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::deadpool::Pool;
use endpoints::email;
use std::sync::Arc;

pub(crate) const EXTREMELY_LOUD_INCORRECT_BUZZER: &str = "[\u{1d404}\u{1d417}\u{1d413}\u{1d411}\u{1d404}\u{1d40c}\u{1d404}\u{1d40b}\u{1d418} \u{1d40b}\u{1d40e}\u{1d414}\u{1d403} \u{1d408}\u{1d40d}\u{1d402}\u{1d40e}\u{1d411}\u{1d411}\u{1d404}\u{1d402}\u{1d413} \u{1d401}\u{1d414}\u{1d419}\u{1d419}\u{1d404}\u{1d411}]";

#[derive(Clone)]
struct AppState(pub(crate) Arc<AppStateInner>);

impl axum::extract::FromRef<AppState> for cookie::Key {
    fn from_ref(input: &AppState) -> Self {
        input.cookie_signing_key.clone()
    }
}

pub(crate) type MokaKV<K, V> = moka::future::Cache<K, V>;
pub(crate) type PooledAsyncPgConnection =
    diesel_async::pooled_connection::deadpool::Object<AsyncPgConnection>;

struct AppStateInner {
    pub http: reqwest::Client,
    pub db_pool: Pool<AsyncPgConnection>,
    pub google_client_id: Box<str>,
    pub google_client_secret: Box<str>,
    pub sessions: MokaKV<uuid::Uuid, Arc<Session>>,
    pub session_ttl: core::time::Duration,

    pub issuer: url::Url,
    pub keys: Jwks,
    // as long as cookie referents live in memory, there is no reason to not vary this key
    pub cookie_signing_key: cookie::Key,
    pub backing_oauth_state_ttl: core::time::Duration,
    pub backing_oauth_states: MokaKV<uuid::Uuid, BackingOauthState>,
    pub auth_codes: MokaKV<uuid::Uuid, Arc<AuthCode>>,
    pub access_tokens: MokaKV<uuid::Uuid, Arc<AccessToken>>,
    pub access_token_ttl: core::time::Duration,
    // refresh tokens in db
    pub refresh_token_ttl: core::time::Duration,

    // value is the expected goog account id during the single re-consent round trip
    pub standalone_goog_states: MokaKV<uuid::Uuid, Option<Arc<str>>>,
    pub last_proof_time: MokaKV<(uuid::Uuid, uuid::Uuid), time::UtcDateTime>,

    pub cloudflare_account_id: uuid::Uuid,
    pub cloudflare_api_token: Box<str>,
    pub email_from_address: Box<str>,
    pub hmac_secret: Box<[u8]>,
    pub email_ttl: core::time::Duration,
}

fn assert_var<T>(var: &str) -> T
where
    T: FromStr,
    <T as FromStr>::Err: Debug,
{
    std::env::var(var)
        .unwrap_or_else(|_| panic!("need ${var}"))
        .parse()
        .unwrap_or_else(|_| panic!("malformed ${var}"))
}

impl AppState {
    pub async fn new() -> Self {
        let config = aws_config::load_defaults(aws_config::BehaviorVersion::v2026_12_14()).await;
        let aws = aws_sdk_s3::Client::new(&config);

        let keys = if let Ok(bucket_name) = std::env::var("AWS_S3_BUCKET_NAME") {
            if let Ok(Some(keys)) = Jwks::from_aws(&aws, &bucket_name).await {
                keys
            } else {
                let keys = Jwks::new().await;
                if keys.to_aws(&aws, &bucket_name).await.is_err() {
                    eprintln!(
                        "warning: couldn't save newly generated keys; they will not persist!"
                    );
                }
                keys
            }
        } else {
            eprintln!("warning: no mount path; keys will not persist!");

            Jwks::new().await
        };

        let session_ttl = core::time::Duration::from_secs(assert_var("SESSION_TTL"));
        let backing_oauth_state_ttl =
            core::time::Duration::from_secs(assert_var("BACKING_OAUTH_STATE_TTL"));
        let access_token_ttl = core::time::Duration::from_secs(assert_var("ACCESS_TOKEN_TTL"));

        Self(Arc::new(AppStateInner {
            http: reqwest::Client::new(),
            db_pool: {
                let db_url = assert_var::<String>("DATABASE_URL");
                let config = AsyncDieselConnectionManager::<AsyncPgConnection>::new(&db_url);
                #[expect(clippy::unwrap_used, reason = "we can crash if setup fails")]
                Pool::builder(config).build().unwrap()
            },
            google_client_id: assert_var::<String>("GOOGLE_CLIENT_ID").into_boxed_str(),
            google_client_secret: assert_var::<String>("GOOGLE_CLIENT_SECRET").into_boxed_str(),
            sessions: MokaKV::builder()
                .max_capacity(10_000)
                .initial_capacity(100)
                .time_to_live(session_ttl)
                .build(),
            session_ttl,
            issuer: {
                let issuer = assert_var::<url::Url>("ISSUER");
                assert!(issuer.host_str().is_some(), "issuer should have host");
                issuer
            },
            keys,
            cookie_signing_key: cookie::Key::generate(),
            backing_oauth_state_ttl,
            backing_oauth_states: MokaKV::builder()
                .max_capacity(10_000)
                .initial_capacity(100)
                .time_to_live(backing_oauth_state_ttl)
                .build(),
            auth_codes: MokaKV::builder()
                .max_capacity(10_000)
                .initial_capacity(100)
                .time_to_live(core::time::Duration::from_secs(assert_var("AUTH_CODE_TTL")))
                .build(),
            access_tokens: MokaKV::builder()
                .max_capacity(10_000)
                .initial_capacity(100)
                .time_to_live(access_token_ttl)
                .build(),
            access_token_ttl,
            refresh_token_ttl: core::time::Duration::from_secs(assert_var("REFRESH_TOKEN_TTL")),
            standalone_goog_states: MokaKV::builder()
                .max_capacity(10_000)
                .initial_capacity(100)
                .time_to_live(backing_oauth_state_ttl)
                .build(),
            last_proof_time: MokaKV::builder()
                .max_capacity(10_000)
                .initial_capacity(100)
                .time_to_live(core::time::Duration::from_secs(assert_var(
                    "TIME_TO_NEXT_PROOF",
                )))
                .build(),
            cloudflare_account_id: assert_var("CLOUDFLARE_ACCOUNT_ID"),
            cloudflare_api_token: assert_var::<String>("CLOUDFLARE_API_TOKEN").into_boxed_str(),
            email_from_address: assert_var::<String>("EMAIL_FROM_ADDRESS").into_boxed_str(),
            hmac_secret: Box::from(assert_var::<String>("HMAC_SECRET").into_bytes()),
            email_ttl: core::time::Duration::from_secs(assert_var("EMAIL_TTL")),
        }))
    }
}

impl Deref for AppState {
    type Target = AppStateInner;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[tokio::main]
async fn main() {
    #[expect(clippy::unwrap_used, reason = "setup may panic")]
    dotenvy::dotenv().unwrap();

    let app_state = AppState::new().await;
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(openid_config::get))
        .nest(
            "/oidc",
            Router::new()
                .route("/jwks.json", get(jwks::get))
                .route("/authorize", get(authorize::get))
                .route("/token", post(token::post))
                .route("/userinfo", get(userinfo::get))
                .merge(login::router()),
        )
        .nest("/oauth/cb", callback::router())
        .nest("/account", account::router())
        .route("/logout", post(logout::post))
        .route("/email", get(email::get_email))
        .route("/email/otp", post(email::post_otp))
        .route("/email/link/submit", post(email::post_link))
        .fallback_service(
            tower_http::services::ServeDir::new("./front-build")
                .append_index_html_on_directories(true),
        )
        .with_state(app_state);

    #[expect(clippy::expect_used, reason = "we cannot proceed without a valid port")]
    let port = std::env::var("PORT")
        .unwrap_or(String::from("1989"))
        .parse::<u16>()
        .expect("$PORT not valid u16 port");

    #[expect(clippy::unwrap_used, reason = "we cannot proceed without binding")]
    let listener = tokio::net::TcpListener::bind((Ipv6Addr::UNSPECIFIED, port))
        .await
        .unwrap();

    println!("serving on {port}...");

    #[expect(clippy::unwrap_used, reason = "never returns")]
    axum::serve(listener, app).await.unwrap();
}
