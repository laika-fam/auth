use crate::db::schema::access_token;
use crate::db::schema::backing_oauth_state;
use crate::db::schema::last_proof_time;
use crate::db::schema::session;
use crate::db::schema::standalone_goog_state;
use crate::db::schema::user_;
use anyhow::Context as _;
use core::ops::Add as _;
use diesel::BoolExpressionMethods as _;
use diesel::ExpressionMethods as _;
use diesel::OptionalExtension as _;
use diesel::QueryDsl as _;
use diesel::SelectableHelper as _;
use diesel_async::RunQueryDsl as _;
use jsonwebkey::KeyUse;
use jsonwebkey::RsaPrivate;
use rand::SeedableRng as _;
use rsa::traits::PrivateKeyParts as _;
use rsa::traits::PublicKeyParts as _;
use serde::Deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::sync::Arc;

#[derive(Debug, Clone, Copy)]
pub(crate) struct UserId(pub uuid::Uuid);

impl Serialize for UserId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(&format_args!("u_{}", self.0.simple()))
    }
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

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum AccountProvenance {
    Google,
    Local,
}

#[derive(Debug, Clone)]
pub(crate) struct BackingOauthState {
    pub client_id: Arc<str>,
    pub redirect_uri: Arc<url::Url>,
    pub state: Option<Arc<str>>,
    pub nonce: Option<Arc<str>>,
    pub code_challenge: Arc<str>,
    pub scope: Arc<str>,
    pub browser_id: uuid::Uuid,
    // go back to goog for more grants
    pub reconsent_for: Option<Arc<str>>,
}

#[derive(Debug, diesel::HasQuery)]
#[diesel(table_name = backing_oauth_state)]
struct BackingOauthStateRow {
    client_id: String,
    redirect_uri: String,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: String,
    scope: String,
    browser_id: uuid::Uuid,
    reconsent_for: Option<String>,
}

impl BackingOauthStateRow {
    fn into_state(self) -> anyhow::Result<BackingOauthState> {
        Ok(BackingOauthState {
            client_id: Arc::from(self.client_id),
            redirect_uri: Arc::new(
                url::Url::parse(&self.redirect_uri).context("parse stored redirect_uri")?,
            ),
            state: self.state.map(Arc::from),
            nonce: self.nonce.map(Arc::from),
            code_challenge: Arc::from(self.code_challenge),
            scope: Arc::from(self.scope),
            browser_id: self.browser_id,
            reconsent_for: self.reconsent_for.map(Arc::from),
        })
    }
}

#[derive(Debug, diesel::Insertable)]
#[diesel(table_name = backing_oauth_state)]
struct BackingOauthStateInsert<'o> {
    id: uuid::Uuid,
    client_id: &'o str,
    redirect_uri: &'o str,
    state: Option<&'o str>,
    nonce: Option<&'o str>,
    code_challenge: &'o str,
    scope: &'o str,
    browser_id: uuid::Uuid,
    reconsent_for: Option<&'o str>,
    expires: time::OffsetDateTime,
}

impl BackingOauthState {
    pub(crate) async fn insert(
        &self,
        db: &mut diesel_async::AsyncPgConnection,
        id: uuid::Uuid,
        ttl: core::time::Duration,
    ) -> anyhow::Result<()> {
        diesel::insert_into(backing_oauth_state::table)
            .values(BackingOauthStateInsert {
                id,
                client_id: &self.client_id,
                redirect_uri: self.redirect_uri.as_str(),
                state: self.state.as_deref(),
                nonce: self.nonce.as_deref(),
                code_challenge: &self.code_challenge,
                scope: &self.scope,
                browser_id: self.browser_id,
                reconsent_for: self.reconsent_for.as_deref(),
                expires: time::OffsetDateTime::now_utc().add(ttl),
            })
            .execute(db)
            .await
            .context("store backing oauth state")?;
        Ok(())
    }

    pub(crate) async fn get(
        db: &mut diesel_async::AsyncPgConnection,
        id: uuid::Uuid,
    ) -> anyhow::Result<Option<Self>> {
        backing_oauth_state::table
            .select(BackingOauthStateRow::as_select())
            .filter(
                backing_oauth_state::id
                    .eq(id)
                    .and(backing_oauth_state::expires.ge(diesel::dsl::now)),
            )
            .first::<BackingOauthStateRow>(db)
            .await
            .optional()
            .context("load backing oauth state")?
            .map(BackingOauthStateRow::into_state)
            .transpose()
    }

    pub(crate) async fn take(
        db: &mut diesel_async::AsyncPgConnection,
        id: uuid::Uuid,
    ) -> anyhow::Result<Option<Self>> {
        diesel::delete(
            backing_oauth_state::table.filter(
                backing_oauth_state::id
                    .eq(id)
                    .and(backing_oauth_state::expires.ge(diesel::dsl::now)),
            ),
        )
        .returning(BackingOauthStateRow::as_select())
        .get_result::<BackingOauthStateRow>(db)
        .await
        .optional()
        .context("take backing oauth state")?
        .map(BackingOauthStateRow::into_state)
        .transpose()
    }
}

#[derive(Debug, diesel::Insertable)]
#[diesel(table_name = standalone_goog_state)]
struct StandaloneGoogStateInsert<'o> {
    id: uuid::Uuid,
    reconsent_for: Option<&'o str>,
    expires: time::OffsetDateTime,
}

pub(crate) async fn insert_standalone_goog_state(
    db: &mut diesel_async::AsyncPgConnection,
    id: uuid::Uuid,
    reconsent_for: Option<&str>,
    ttl: core::time::Duration,
) -> anyhow::Result<()> {
    diesel::insert_into(standalone_goog_state::table)
        .values(StandaloneGoogStateInsert {
            id,
            reconsent_for,
            expires: time::OffsetDateTime::now_utc().add(ttl),
        })
        .execute(db)
        .await
        .context("store standalone goog state")?;
    Ok(())
}

pub(crate) async fn get_standalone_goog_state(
    db: &mut diesel_async::AsyncPgConnection,
    id: uuid::Uuid,
) -> anyhow::Result<Option<Option<Arc<str>>>> {
    Ok(standalone_goog_state::table
        .select(standalone_goog_state::reconsent_for)
        .filter(
            standalone_goog_state::id
                .eq(id)
                .and(standalone_goog_state::expires.ge(diesel::dsl::now)),
        )
        .first::<Option<String>>(db)
        .await
        .optional()
        .context("load standalone goog state")?
        .map(|reconsent_for| reconsent_for.map(Arc::from)))
}

pub(crate) async fn take_standalone_goog_state(
    db: &mut diesel_async::AsyncPgConnection,
    id: uuid::Uuid,
) -> anyhow::Result<Option<Option<Arc<str>>>> {
    Ok(diesel::delete(
        standalone_goog_state::table.filter(
            standalone_goog_state::id
                .eq(id)
                .and(standalone_goog_state::expires.ge(diesel::dsl::now)),
        ),
    )
    .returning(standalone_goog_state::reconsent_for)
    .get_result::<Option<String>>(db)
    .await
    .optional()
    .context("take standalone goog state")?
    .map(|reconsent_for| reconsent_for.map(Arc::from)))
}

#[derive(Debug)]
pub(crate) struct Session {
    pub user_id: UserId,
    pub browser_id: uuid::Uuid,
    pub email: Box<str>,
    pub email_verified: bool,
    pub name: Box<str>,
    pub given_name: Option<Box<str>>,
    pub family_name: Option<Box<str>>,
    pub picture: Option<Box<str>>,
    pub locale: Option<Box<str>>,
    pub scope: Box<str>,
    pub google_access_token: Option<Box<str>>,
    pub has_google_grant: bool,
    pub google_token_expiry: Option<time::UtcDateTime>,
}

#[derive(Debug, diesel::HasQuery)]
#[diesel(table_name = session)]
struct SessionRow {
    user_id: uuid::Uuid,
    browser_id: uuid::Uuid,
    email_verified: bool,
    name: String,
    given_name: Option<String>,
    family_name: Option<String>,
    picture: Option<String>,
    locale: Option<String>,
    scope: String,
    google_access_token: Option<String>,
    has_google_grant: bool,
    google_token_expiry: Option<time::OffsetDateTime>,
}

impl SessionRow {
    fn into_session(self, email: String) -> Session {
        Session {
            user_id: UserId(self.user_id),
            browser_id: self.browser_id,
            email: email.into_boxed_str(),
            email_verified: self.email_verified,
            name: self.name.into_boxed_str(),
            given_name: self.given_name.map(String::into_boxed_str),
            family_name: self.family_name.map(String::into_boxed_str),
            picture: self.picture.map(String::into_boxed_str),
            locale: self.locale.map(String::into_boxed_str),
            scope: self.scope.into_boxed_str(),
            google_access_token: self.google_access_token.map(String::into_boxed_str),
            has_google_grant: self.has_google_grant,
            google_token_expiry: self.google_token_expiry.map(Into::into),
        }
    }
}

#[derive(Debug, diesel::Insertable)]
#[diesel(table_name = session)]
struct SessionInsert<'o> {
    id: uuid::Uuid,
    user_id: uuid::Uuid,
    browser_id: uuid::Uuid,
    email_verified: bool,
    name: &'o str,
    given_name: Option<&'o str>,
    family_name: Option<&'o str>,
    picture: Option<&'o str>,
    locale: Option<&'o str>,
    scope: &'o str,
    google_access_token: Option<&'o str>,
    has_google_grant: bool,
    google_token_expiry: Option<time::OffsetDateTime>,
    expires: time::OffsetDateTime,
}

impl Session {
    pub(crate) async fn insert(
        &self,
        db: &mut diesel_async::AsyncPgConnection,
        id: uuid::Uuid,
        ttl: core::time::Duration,
    ) -> anyhow::Result<()> {
        diesel::insert_into(session::table)
            .values(SessionInsert {
                id,
                user_id: self.user_id.0,
                browser_id: self.browser_id,
                email_verified: self.email_verified,
                name: &self.name,
                given_name: self.given_name.as_deref(),
                family_name: self.family_name.as_deref(),
                picture: self.picture.as_deref(),
                locale: self.locale.as_deref(),
                scope: &self.scope,
                google_access_token: self.google_access_token.as_deref(),
                has_google_grant: self.has_google_grant,
                google_token_expiry: self.google_token_expiry.map(Into::into),
                expires: time::OffsetDateTime::now_utc().add(ttl),
            })
            .execute(db)
            .await
            .context("store session")?;
        Ok(())
    }

    pub(crate) async fn get(
        db: &mut diesel_async::AsyncPgConnection,
        id: uuid::Uuid,
    ) -> anyhow::Result<Option<Self>> {
        Ok(session::table
            .inner_join(user_::table)
            .select((SessionRow::as_select(), user_::email))
            .filter(
                session::id
                    .eq(id)
                    .and(session::expires.ge(diesel::dsl::now)),
            )
            .first::<(SessionRow, String)>(db)
            .await
            .optional()
            .context("load session")?
            .map(|(row, email)| row.into_session(email)))
    }

    pub(crate) async fn delete(
        db: &mut diesel_async::AsyncPgConnection,
        id: uuid::Uuid,
    ) -> anyhow::Result<()> {
        diesel::delete(session::table.filter(session::id.eq(id)))
            .execute(db)
            .await
            .context("delete session")?;
        Ok(())
    }
}

#[derive(Debug, diesel::Insertable)]
#[diesel(table_name = last_proof_time)]
struct LastProofTimeInsert {
    user_id: uuid::Uuid,
    browser_id: uuid::Uuid,
    proved_at: time::OffsetDateTime,
    expires: time::OffsetDateTime,
}

pub(crate) async fn insert_last_proof_time(
    db: &mut diesel_async::AsyncPgConnection,
    user_id: uuid::Uuid,
    browser_id: uuid::Uuid,
    proved_at: time::UtcDateTime,
    ttl: core::time::Duration,
) -> anyhow::Result<()> {
    let proved_at = time::OffsetDateTime::from(proved_at);
    diesel::insert_into(last_proof_time::table)
        .values(LastProofTimeInsert {
            user_id,
            browser_id,
            proved_at,
            expires: proved_at.add(ttl),
        })
        .on_conflict((last_proof_time::user_id, last_proof_time::browser_id))
        .do_update()
        .set((
            last_proof_time::proved_at.eq(proved_at),
            last_proof_time::expires.eq(proved_at.add(ttl)),
        ))
        .execute(db)
        .await
        .context("store last proof time")?;
    Ok(())
}

#[derive(Debug)]
pub(crate) struct AuthCode {
    pub session: Session,
    pub client_id: Box<str>,
    pub redirect_uri: url::Url,
    pub nonce: Option<Box<str>>,
    pub code_challenge: Box<str>,
}

impl AuthCode {
    pub fn new(session: Session, backing_state: &BackingOauthState) -> Self {
        Self {
            session,
            client_id: backing_state.client_id.to_string().into_boxed_str(),
            redirect_uri: (*backing_state.redirect_uri).clone(),
            nonce: backing_state
                .nonce
                .as_deref()
                .map(|nonce| nonce.to_owned().into_boxed_str()),
            code_challenge: backing_state.code_challenge.to_string().into_boxed_str(),
        }
    }
}

#[derive(Debug, diesel::HasQuery)]
#[diesel(table_name = crate::db::schema::auth_code)]
struct AuthCodeRow {
    user_id: uuid::Uuid,
    browser_id: uuid::Uuid,
    email_verified: bool,
    name: String,
    given_name: Option<String>,
    family_name: Option<String>,
    picture: Option<String>,
    locale: Option<String>,
    scope: String,
    google_access_token: Option<String>,
    has_google_grant: bool,
    google_token_expiry: Option<time::OffsetDateTime>,
    client_id: String,
    redirect_uri: String,
    nonce: Option<String>,
    code_challenge: String,
}

impl AuthCodeRow {
    fn into_auth_code(self, email: String) -> anyhow::Result<AuthCode> {
        Ok(AuthCode {
            session: SessionRow {
                user_id: self.user_id,
                browser_id: self.browser_id,
                email_verified: self.email_verified,
                name: self.name,
                given_name: self.given_name,
                family_name: self.family_name,
                picture: self.picture,
                locale: self.locale,
                scope: self.scope,
                google_access_token: self.google_access_token,
                has_google_grant: self.has_google_grant,
                google_token_expiry: self.google_token_expiry,
            }
            .into_session(email),
            client_id: self.client_id.into_boxed_str(),
            redirect_uri: url::Url::parse(&self.redirect_uri)
                .context("parse stored redirect_uri")?,
            nonce: self.nonce.map(String::into_boxed_str),
            code_challenge: self.code_challenge.into_boxed_str(),
        })
    }
}

#[derive(Debug, diesel::Insertable)]
#[diesel(table_name = crate::db::schema::auth_code)]
struct AuthCodeInsert<'o> {
    id: uuid::Uuid,
    user_id: uuid::Uuid,
    browser_id: uuid::Uuid,
    email_verified: bool,
    name: &'o str,
    given_name: Option<&'o str>,
    family_name: Option<&'o str>,
    picture: Option<&'o str>,
    locale: Option<&'o str>,
    scope: &'o str,
    google_access_token: Option<&'o str>,
    has_google_grant: bool,
    google_token_expiry: Option<time::OffsetDateTime>,
    client_id: &'o str,
    redirect_uri: &'o str,
    nonce: Option<&'o str>,
    code_challenge: &'o str,
    expires: time::OffsetDateTime,
}

impl AuthCode {
    pub(crate) async fn insert(
        &self,
        db: &mut diesel_async::AsyncPgConnection,
        id: uuid::Uuid,
        ttl: core::time::Duration,
    ) -> anyhow::Result<()> {
        let session = &self.session;
        diesel::insert_into(crate::db::schema::auth_code::table)
            .values(AuthCodeInsert {
                id,
                user_id: session.user_id.0,
                browser_id: session.browser_id,
                email_verified: session.email_verified,
                name: &session.name,
                given_name: session.given_name.as_deref(),
                family_name: session.family_name.as_deref(),
                picture: session.picture.as_deref(),
                locale: session.locale.as_deref(),
                scope: &session.scope,
                google_access_token: session.google_access_token.as_deref(),
                has_google_grant: session.has_google_grant,
                google_token_expiry: session.google_token_expiry.map(Into::into),
                client_id: &self.client_id,
                redirect_uri: self.redirect_uri.as_str(),
                nonce: self.nonce.as_deref(),
                code_challenge: &self.code_challenge,
                expires: time::OffsetDateTime::now_utc().add(ttl),
            })
            .execute(db)
            .await
            .context("store auth code")?;
        Ok(())
    }

    pub(crate) async fn take(
        db: &mut diesel_async::AsyncPgConnection,
        id: uuid::Uuid,
    ) -> anyhow::Result<Option<Self>> {
        let Some(row) = diesel::delete(
            crate::db::schema::auth_code::table.filter(
                crate::db::schema::auth_code::id
                    .eq(id)
                    .and(crate::db::schema::auth_code::expires.ge(diesel::dsl::now)),
            ),
        )
        .returning(AuthCodeRow::as_select())
        .get_result::<AuthCodeRow>(db)
        .await
        .optional()
        .context("take auth code")?
        else {
            return Ok(None);
        };

        let email = user_::table
            .select(user_::email)
            .filter(user_::id.eq(row.user_id))
            .first::<String>(db)
            .await
            .context("load auth code user email")?;

        Ok(Some(row.into_auth_code(email)?))
    }
}

#[derive(Debug)]
pub(crate) struct AccessToken {
    pub user_id: UserId,
    pub email: String,
    pub email_verified: bool,
    pub name: String,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub picture: Option<String>,
    pub locale: Option<String>,
    pub client_id: String,
    pub groups: &'static [&'static str],
    pub scope: String,
    pub exp: time::UtcDateTime,
}

#[derive(Debug, diesel::HasQuery)]
#[diesel(table_name = access_token)]
struct AccessTokenRow {
    user_id: uuid::Uuid,
    email_verified: bool,
    name: String,
    given_name: Option<String>,
    family_name: Option<String>,
    picture: Option<String>,
    locale: Option<String>,
    client_id: String,
    scope: String,
    exp: time::OffsetDateTime,
}

impl AccessTokenRow {
    fn into_token(self, email: String) -> AccessToken {
        AccessToken {
            user_id: UserId(self.user_id),
            email,
            email_verified: self.email_verified,
            name: self.name,
            given_name: self.given_name,
            family_name: self.family_name,
            picture: self.picture,
            locale: self.locale,
            client_id: self.client_id,
            groups: &[],
            scope: self.scope,
            exp: self.exp.into(),
        }
    }
}

#[derive(Debug, diesel::Insertable)]
#[diesel(table_name = access_token)]
struct AccessTokenInsert<'o> {
    id: uuid::Uuid,
    user_id: uuid::Uuid,
    email_verified: bool,
    name: &'o str,
    given_name: Option<&'o str>,
    family_name: Option<&'o str>,
    picture: Option<&'o str>,
    locale: Option<&'o str>,
    client_id: &'o str,
    scope: &'o str,
    exp: time::OffsetDateTime,
}

impl AccessToken {
    pub(crate) async fn insert(
        &self,
        db: &mut diesel_async::AsyncPgConnection,
        id: uuid::Uuid,
    ) -> anyhow::Result<()> {
        diesel::insert_into(access_token::table)
            .values(AccessTokenInsert {
                id,
                user_id: self.user_id.0,
                email_verified: self.email_verified,
                name: &self.name,
                given_name: self.given_name.as_deref(),
                family_name: self.family_name.as_deref(),
                picture: self.picture.as_deref(),
                locale: self.locale.as_deref(),
                client_id: &self.client_id,
                scope: &self.scope,
                exp: self.exp.into(),
            })
            .execute(db)
            .await
            .context("store access token")?;
        Ok(())
    }

    pub(crate) async fn get(
        db: &mut diesel_async::AsyncPgConnection,
        id: uuid::Uuid,
    ) -> anyhow::Result<Option<Self>> {
        Ok(access_token::table
            .inner_join(user_::table)
            .select((AccessTokenRow::as_select(), user_::email))
            .filter(access_token::id.eq(id))
            .first::<(AccessTokenRow, String)>(db)
            .await
            .optional()
            .context("load access token")?
            .map(|(row, email)| row.into_token(email)))
    }

    pub(crate) async fn delete(
        db: &mut diesel_async::AsyncPgConnection,
        id: uuid::Uuid,
    ) -> anyhow::Result<()> {
        diesel::delete(access_token::table.filter(access_token::id.eq(id)))
            .execute(db)
            .await
            .context("delete access token")?;
        Ok(())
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
