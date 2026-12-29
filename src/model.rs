use anyhow::Context as _;
use axum::http::StatusCode;
use chrono::Utc;
use diesel::HasQuery;
use diesel::Insertable;
use jsonwebkey::KeyUse;
use jsonwebkey::RsaPrivate;
use rand::SeedableRng as _;
use rsa::traits::PrivateKeyParts as _;
use rsa::traits::PublicKeyParts as _;
use serde::Deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::sync::Arc;

pub(crate) type Result<T> = core::result::Result<T, AnyhowBridge>;

#[derive(Debug)]
pub(crate) struct AnyhowBridge(Box<(anyhow::Error, StatusCode)>);

impl core::fmt::Display for AnyhowBridge {
    #[inline]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.0.fmt(f)
    }
}

impl<T> From<T> for AnyhowBridge
where
    T: Into<anyhow::Error>,
{
    #[inline]
    fn from(value: T) -> Self {
        Self(Box::new((value.into(), StatusCode::INTERNAL_SERVER_ERROR)))
    }
}

pub(crate) trait WithStatusCode<T> {
    fn with_status_code(self, code: StatusCode) -> Result<T>;
}

impl<T, E> WithStatusCode<T> for core::result::Result<T, E>
where
    E: Into<anyhow::Error>,
{
    #[inline]
    fn with_status_code(self, code: StatusCode) -> Result<T> {
        self.map_err(|err| AnyhowBridge(Box::new((err.into(), code))))
    }
}

impl axum::response::IntoResponse for AnyhowBridge {
    #[inline]
    fn into_response(self) -> axum::response::Response {
        (
            self.0.1,
            axum::Json(serde_json::json!({
                "error": self.0.0.to_string(),
            })),
        )
            .into_response()
    }
}

pub(crate) trait ToFromAws: Sized + Serialize + DeserializeOwned {
    const S3_KEY: &'static str;

    async fn from_aws(aws: &aws_sdk_s3::Client, bucket_name: &str) -> anyhow::Result<Option<Self>> {
        let mut dl_buf = Vec::new();
        Ok(
            match aws
                .get_object()
                .bucket(bucket_name)
                .key(Self::S3_KEY)
                .send()
                .await
            {
                Ok(mut stream) => {
                    while let Some(bytes) = stream
                        .body
                        .try_next()
                        .await
                        .with_context(|| format!("next from {bucket_name} download stream"))?
                    {
                        dl_buf.extend(bytes);
                    }
                    Some(
                        serde_json::from_slice(&dl_buf)
                            .with_context(|| format!("parse {bucket_name}"))?,
                    )
                }
                Err(aws_sdk_s3::error::SdkError::ServiceError(e)) if e.err().is_no_such_key() => {
                    None
                }
                Err(e) => {
                    return Err(anyhow::Error::new(e).context(format!(
                        "can't download {bucket_name} from bucket (does it exist?)"
                    )));
                }
            },
        )
    }

    async fn to_aws(&self, aws: &aws_sdk_s3::Client, bucket_name: &str) -> anyhow::Result<()> {
        aws.put_object()
            .bucket(bucket_name)
            .key(Self::S3_KEY)
            .body(
                serde_json::to_vec_pretty(self)
                    .context("serialize to s3")?
                    .into(),
            )
            .send()
            .await
            .context("upload new state to s3")?;

        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Jwks {
    pub key_id: uuid::Uuid,
    pub public: jsonwebkey::JsonWebKey,
    pub private: jsonwebkey::JsonWebKey,
}

impl ToFromAws for Jwks {
    const S3_KEY: &'static str = "jwks.json";
}

impl Jwks {
    #[expect(clippy::unused_async, reason = "may be async on wasm")]
    #[expect(clippy::unused_async_trait_impl, reason = "may be async on wasm")]
    pub(crate) async fn new() -> Self {
        let mut rng = rand::rngs::ChaCha20Rng::from_rng(&mut rand::rng());
        // safety: 4096 > 1024 minimum bits
        let private_gen = unsafe { rsa::PrivateKey::new(&mut rng, 4096).unwrap_unchecked() };
        assert_eq!(
            *private_gen.e_bytes(),
            [0x01, 0x00, 0x01],
            "generated RSA key should have exponent 65537"
        );

        let rsa = jsonwebkey::Key::RSA {
            public: jsonwebkey::RsaPublic {
                e: jsonwebkey::PublicExponent,
                n: private_gen.n_bytes().into(),
            },
            private: Some(RsaPrivate {
                d: private_gen.d().to_be_bytes_trimmed_vartime().into(),
                p: private_gen
                    .primes()
                    .first()
                    .map(|v| v.to_be_bytes_trimmed_vartime().into()),
                q: private_gen
                    .primes()
                    .get(1)
                    .map(|v| v.to_be_bytes_trimmed_vartime().into()),
                dp: private_gen
                    .dp()
                    .map(|v| v.to_be_bytes_trimmed_vartime().into()),
                dq: private_gen
                    .dq()
                    .map(|v| v.to_be_bytes_trimmed_vartime().into()),
                qi: private_gen
                    .qinv()
                    .map(|v| v.retrieve().to_be_bytes_trimmed_vartime().into()),
            }),
        };

        let key_id = uuid::Uuid::new_v4();

        let mut public_jwk = jsonwebkey::JsonWebKey::new(
            // safety: there is a public part
            unsafe { rsa.clone().to_public().unwrap_unchecked().into_owned() },
        );

        // safety: RS256 is correct for an RSA key
        unsafe {
            public_jwk
                .set_algorithm(jsonwebkey::Algorithm::RS256)
                .unwrap_unchecked();
        }
        public_jwk.key_use = Some(KeyUse::Signing);
        public_jwk.key_id = Some(key_id.to_string());

        let mut private_jwk = jsonwebkey::JsonWebKey::new(rsa);
        // safety: RS256 is correct for an RSA key
        unsafe {
            private_jwk
                .set_algorithm(jsonwebkey::Algorithm::RS256)
                .unwrap_unchecked();
        }
        private_jwk.key_id = Some(key_id.to_string());

        Self {
            key_id,
            public: public_jwk,
            private: private_jwk,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct BackingOauthState {
    pub client_id: Arc<str>,
    pub redirect_uri: Arc<url::Url>,
    pub state: Option<Arc<str>>,
    pub nonce: Option<Arc<str>>,
    pub code_challenge: Arc<str>,
    pub scope: Arc<str>,
    // go back to goog for more grants
    pub reconsent_for: Option<Arc<str>>,
}

#[derive(Debug, Clone)]
pub(crate) struct AuthCode {
    pub session: Arc<Session>,
    pub client_id: Arc<str>,
    pub redirect_uri: Arc<url::Url>,
    pub nonce: Option<Arc<str>>,
    pub code_challenge: Arc<str>,
}

pub(crate) const SESSION_COOKIE_NAME: &str = "sess";

// id of a user_ row; serialized as u_ followed by the simple uuid form
#[derive(Debug, Clone, Copy)]
pub(crate) struct UserId(pub uuid::Uuid);

impl Serialize for UserId {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(&format_args!("u_{}", self.0.simple()))
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Session {
    pub user_id: UserId,
    pub email: Arc<str>,
    pub email_verified: bool,
    pub name: Arc<str>,
    pub given_name: Option<Arc<str>>,
    pub family_name: Option<Arc<str>>,
    pub picture: Option<Arc<str>>,
    pub locale: Option<Arc<str>>,
    pub scope: Arc<str>,
    pub google_access_token: Option<Arc<str>>,
    // the goog refresh token itself stays in the google_grant table under user_id
    pub has_google_grant: bool,
    pub google_token_expiry: Option<chrono::DateTime<Utc>>,
}

#[derive(Copy, Clone)]
pub(crate) struct SimpleUuidBuf([u8; uuid::fmt::Simple::LENGTH]);

impl From<uuid::Uuid> for SimpleUuidBuf {
    #[inline]
    fn from(value: uuid::Uuid) -> Self {
        let mut buf = [0u8; uuid::fmt::Simple::LENGTH];
        value.simple().encode_lower(&mut buf);
        Self(buf)
    }
}

impl AsRef<str> for SimpleUuidBuf {
    #[inline]
    fn as_ref(&self) -> &str {
        // safety: uuid crate wrote ASCII
        unsafe { str::from_utf8_unchecked(&self.0) }
    }
}

#[derive(Debug)]
pub(crate) struct AccessToken {
    pub user_id: UserId,
    pub email: Arc<str>,
    pub email_verified: bool,
    pub name: Arc<str>,
    pub given_name: Option<Arc<str>>,
    pub family_name: Option<Arc<str>>,
    pub picture: Option<Arc<str>>,
    pub locale: Option<Arc<str>>,
    pub groups: &'static [&'static str],
    pub scope: Arc<str>,
    pub exp: chrono::DateTime<Utc>,
}

// references instead of Arc because this may come to/from redis
#[derive(Debug, Insertable)]
#[diesel(table_name = crate::db::schema::refresh_token)]
pub(crate) struct RefreshTokenInsert<'o> {
    pub user_id: uuid::Uuid,
    pub email: &'o str,
    pub name: &'o str,
    pub picture: Option<&'o str>,
    pub client_id: &'o str,
    pub scope: &'o str,
    pub google_grant_id: Option<uuid::Uuid>,
    pub expires: chrono::DateTime<Utc>,
}

#[derive(Debug, HasQuery)]
#[diesel(table_name = crate::db::schema::refresh_token)]
pub(crate) struct RefreshTokenSelect {
    pub user_id: uuid::Uuid,
    pub email: String,
    pub name: String,
    pub picture: Option<String>,
    pub client_id: String,
    pub scope: String,
    pub google_grant_id: Option<uuid::Uuid>,
}

#[derive(Debug, Insertable)]
#[diesel(table_name = crate::db::schema::google_grant)]
pub(crate) struct GoogleGrantInsert<'o> {
    pub user_id: uuid::Uuid,
    pub refresh_token: &'o str,
    pub scope: &'o str,
}
