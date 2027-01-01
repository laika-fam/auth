use crate::db::schema::access_token;
use crate::db::schema::auth_code;
use crate::db::schema::backing_oauth_state;
use crate::db::schema::last_proof_time;
use crate::db::schema::session;
use crate::db::schema::standalone_goog_state;
use crate::model::AccessToken;
use crate::model::AuthCode;
use crate::model::BackingOauthState;
use crate::model::Session;
use crate::model::UserId;
use anyhow::Context as _;
use core::ops::Add as _;
use diesel::BoolExpressionMethods as _;
use diesel::ExpressionMethods as _;
use diesel::HasQuery;
use diesel::Insertable;
use diesel::OptionalExtension as _;
use diesel::QueryDsl as _;
use diesel::SelectableHelper as _;
use diesel_async::AsyncPgConnection;
use diesel_async::RunQueryDsl as _;
use std::sync::Arc;

fn expires_after(ttl: core::time::Duration) -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc().add(ttl)
}

fn parse_url(value: &str) -> anyhow::Result<url::Url> {
    url::Url::parse(value).context("parse stored redirect_uri")
}

struct SessionParts {
    user_id: uuid::Uuid,
    browser_id: uuid::Uuid,
    email: String,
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

impl SessionParts {
    fn into_session(self) -> Session {
        Session {
            user_id: UserId(self.user_id),
            browser_id: self.browser_id,
            email: Arc::from(self.email),
            email_verified: self.email_verified,
            name: Arc::from(self.name),
            given_name: self.given_name.map(Arc::from),
            family_name: self.family_name.map(Arc::from),
            picture: self.picture.map(Arc::from),
            locale: self.locale.map(Arc::from),
            scope: Arc::from(self.scope),
            google_access_token: self.google_access_token.map(Arc::from),
            has_google_grant: self.has_google_grant,
            google_token_expiry: self.google_token_expiry.map(Into::into),
        }
    }
}

#[derive(Debug, Insertable)]
#[diesel(table_name = session)]
struct SessionInsert<'o> {
    id: uuid::Uuid,
    user_id: uuid::Uuid,
    browser_id: uuid::Uuid,
    email: &'o str,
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

#[derive(Debug, HasQuery)]
#[diesel(table_name = session)]
struct SessionSelect {
    user_id: uuid::Uuid,
    browser_id: uuid::Uuid,
    email: String,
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

impl SessionSelect {
    fn into_session(self) -> Session {
        SessionParts {
            user_id: self.user_id,
            browser_id: self.browser_id,
            email: self.email,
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
        .into_session()
    }
}

pub(crate) async fn insert_session(
    db: &mut AsyncPgConnection,
    id: uuid::Uuid,
    session: &Session,
    ttl: core::time::Duration,
) -> anyhow::Result<()> {
    diesel::insert_into(session::table)
        .values(SessionInsert {
            id,
            user_id: session.user_id.0,
            browser_id: session.browser_id,
            email: &session.email,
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
            expires: expires_after(ttl),
        })
        .execute(db)
        .await
        .context("store session")?;
    Ok(())
}

pub(crate) async fn get_session(
    db: &mut AsyncPgConnection,
    id: uuid::Uuid,
) -> anyhow::Result<Option<Session>> {
    Ok(session::table
        .select(SessionSelect::as_select())
        .filter(
            session::id
                .eq(id)
                .and(session::expires.ge(diesel::dsl::now)),
        )
        .first::<SessionSelect>(db)
        .await
        .optional()
        .context("load session")?
        .map(SessionSelect::into_session))
}

pub(crate) async fn delete_session(
    db: &mut AsyncPgConnection,
    id: uuid::Uuid,
) -> anyhow::Result<()> {
    diesel::delete(session::table.filter(session::id.eq(id)))
        .execute(db)
        .await
        .context("delete session")?;
    Ok(())
}

#[derive(Debug, Insertable)]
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

#[derive(Debug, HasQuery)]
#[diesel(table_name = backing_oauth_state)]
struct BackingOauthStateSelect {
    client_id: String,
    redirect_uri: String,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: String,
    scope: String,
    browser_id: uuid::Uuid,
    reconsent_for: Option<String>,
}

impl BackingOauthStateSelect {
    fn into_state(self) -> anyhow::Result<BackingOauthState> {
        Ok(BackingOauthState {
            client_id: Arc::from(self.client_id),
            redirect_uri: Arc::new(parse_url(&self.redirect_uri)?),
            state: self.state.map(Arc::from),
            nonce: self.nonce.map(Arc::from),
            code_challenge: Arc::from(self.code_challenge),
            scope: Arc::from(self.scope),
            browser_id: self.browser_id,
            reconsent_for: self.reconsent_for.map(Arc::from),
        })
    }
}

pub(crate) async fn insert_backing_oauth_state(
    db: &mut AsyncPgConnection,
    id: uuid::Uuid,
    backing_state: &BackingOauthState,
    ttl: core::time::Duration,
) -> anyhow::Result<()> {
    diesel::insert_into(backing_oauth_state::table)
        .values(BackingOauthStateInsert {
            id,
            client_id: &backing_state.client_id,
            redirect_uri: backing_state.redirect_uri.as_str(),
            state: backing_state.state.as_deref(),
            nonce: backing_state.nonce.as_deref(),
            code_challenge: &backing_state.code_challenge,
            scope: &backing_state.scope,
            browser_id: backing_state.browser_id,
            reconsent_for: backing_state.reconsent_for.as_deref(),
            expires: expires_after(ttl),
        })
        .execute(db)
        .await
        .context("store backing oauth state")?;
    Ok(())
}

pub(crate) async fn get_backing_oauth_state(
    db: &mut AsyncPgConnection,
    id: uuid::Uuid,
) -> anyhow::Result<Option<BackingOauthState>> {
    backing_oauth_state::table
        .select(BackingOauthStateSelect::as_select())
        .filter(
            backing_oauth_state::id
                .eq(id)
                .and(backing_oauth_state::expires.ge(diesel::dsl::now)),
        )
        .first::<BackingOauthStateSelect>(db)
        .await
        .optional()
        .context("load backing oauth state")?
        .map(BackingOauthStateSelect::into_state)
        .transpose()
}

pub(crate) async fn take_backing_oauth_state(
    db: &mut AsyncPgConnection,
    id: uuid::Uuid,
) -> anyhow::Result<Option<BackingOauthState>> {
    diesel::delete(
        backing_oauth_state::table.filter(
            backing_oauth_state::id
                .eq(id)
                .and(backing_oauth_state::expires.ge(diesel::dsl::now)),
        ),
    )
    .returning(BackingOauthStateSelect::as_select())
    .get_result::<BackingOauthStateSelect>(db)
    .await
    .optional()
    .context("take backing oauth state")?
    .map(BackingOauthStateSelect::into_state)
    .transpose()
}

#[derive(Debug, Insertable)]
#[diesel(table_name = auth_code)]
struct AuthCodeInsert<'o> {
    id: uuid::Uuid,
    user_id: uuid::Uuid,
    browser_id: uuid::Uuid,
    email: &'o str,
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

#[derive(Debug, HasQuery)]
#[diesel(table_name = auth_code)]
struct AuthCodeSelect {
    user_id: uuid::Uuid,
    browser_id: uuid::Uuid,
    email: String,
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

impl AuthCodeSelect {
    fn into_auth_code(self) -> anyhow::Result<AuthCode> {
        Ok(AuthCode {
            session: Arc::new(
                SessionParts {
                    user_id: self.user_id,
                    browser_id: self.browser_id,
                    email: self.email,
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
                .into_session(),
            ),
            client_id: Arc::from(self.client_id),
            redirect_uri: Arc::new(parse_url(&self.redirect_uri)?),
            nonce: self.nonce.map(Arc::from),
            code_challenge: Arc::from(self.code_challenge),
        })
    }
}

pub(crate) async fn insert_auth_code(
    db: &mut AsyncPgConnection,
    id: uuid::Uuid,
    auth_code: &AuthCode,
    ttl: core::time::Duration,
) -> anyhow::Result<()> {
    let session = &auth_code.session;
    diesel::insert_into(auth_code::table)
        .values(AuthCodeInsert {
            id,
            user_id: session.user_id.0,
            browser_id: session.browser_id,
            email: &session.email,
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
            client_id: &auth_code.client_id,
            redirect_uri: auth_code.redirect_uri.as_str(),
            nonce: auth_code.nonce.as_deref(),
            code_challenge: &auth_code.code_challenge,
            expires: expires_after(ttl),
        })
        .execute(db)
        .await
        .context("store auth code")?;
    Ok(())
}

pub(crate) async fn take_auth_code(
    db: &mut AsyncPgConnection,
    id: uuid::Uuid,
) -> anyhow::Result<Option<AuthCode>> {
    diesel::delete(
        auth_code::table.filter(
            auth_code::id
                .eq(id)
                .and(auth_code::expires.ge(diesel::dsl::now)),
        ),
    )
    .returning(AuthCodeSelect::as_select())
    .get_result::<AuthCodeSelect>(db)
    .await
    .optional()
    .context("take auth code")?
    .map(AuthCodeSelect::into_auth_code)
    .transpose()
}

#[derive(Debug, Insertable)]
#[diesel(table_name = access_token)]
struct AccessTokenInsert<'o> {
    id: uuid::Uuid,
    user_id: uuid::Uuid,
    email: &'o str,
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

#[derive(Debug, HasQuery)]
#[diesel(table_name = access_token)]
struct AccessTokenSelect {
    user_id: uuid::Uuid,
    email: String,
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

pub(crate) struct StoredAccessToken {
    pub token: AccessToken,
    pub client_id: String,
}

pub(crate) async fn insert_access_token(
    db: &mut AsyncPgConnection,
    id: uuid::Uuid,
    token: &AccessToken,
    client_id: &str,
) -> anyhow::Result<()> {
    diesel::insert_into(access_token::table)
        .values(AccessTokenInsert {
            id,
            user_id: token.user_id.0,
            email: &token.email,
            email_verified: token.email_verified,
            name: &token.name,
            given_name: token.given_name.as_deref(),
            family_name: token.family_name.as_deref(),
            picture: token.picture.as_deref(),
            locale: token.locale.as_deref(),
            client_id,
            scope: &token.scope,
            exp: token.exp.into(),
        })
        .execute(db)
        .await
        .context("store access token")?;
    Ok(())
}

pub(crate) async fn get_access_token(
    db: &mut AsyncPgConnection,
    id: uuid::Uuid,
) -> anyhow::Result<Option<StoredAccessToken>> {
    Ok(access_token::table
        .select(AccessTokenSelect::as_select())
        .filter(access_token::id.eq(id))
        .first::<AccessTokenSelect>(db)
        .await
        .optional()
        .context("load access token")?
        .map(|row| StoredAccessToken {
            token: AccessToken {
                user_id: UserId(row.user_id),
                email: Arc::from(row.email),
                email_verified: row.email_verified,
                name: Arc::from(row.name),
                given_name: row.given_name.map(Arc::from),
                family_name: row.family_name.map(Arc::from),
                picture: row.picture.map(Arc::from),
                locale: row.locale.map(Arc::from),
                groups: &[],
                scope: Arc::from(row.scope),
                exp: row.exp.into(),
            },
            client_id: row.client_id,
        }))
}

pub(crate) async fn delete_access_token(
    db: &mut AsyncPgConnection,
    id: uuid::Uuid,
) -> anyhow::Result<()> {
    diesel::delete(access_token::table.filter(access_token::id.eq(id)))
        .execute(db)
        .await
        .context("delete access token")?;
    Ok(())
}

#[derive(Debug, Insertable)]
#[diesel(table_name = standalone_goog_state)]
struct StandaloneGoogStateInsert<'o> {
    id: uuid::Uuid,
    reconsent_for: Option<&'o str>,
    expires: time::OffsetDateTime,
}

pub(crate) async fn insert_standalone_goog_state(
    db: &mut AsyncPgConnection,
    id: uuid::Uuid,
    reconsent_for: Option<&str>,
    ttl: core::time::Duration,
) -> anyhow::Result<()> {
    diesel::insert_into(standalone_goog_state::table)
        .values(StandaloneGoogStateInsert {
            id,
            reconsent_for,
            expires: expires_after(ttl),
        })
        .execute(db)
        .await
        .context("store standalone goog state")?;
    Ok(())
}

pub(crate) async fn get_standalone_goog_state(
    db: &mut AsyncPgConnection,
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
    db: &mut AsyncPgConnection,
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

#[derive(Debug, Insertable)]
#[diesel(table_name = last_proof_time)]
struct LastProofTimeInsert {
    user_id: uuid::Uuid,
    browser_id: uuid::Uuid,
    proved_at: time::OffsetDateTime,
    expires: time::OffsetDateTime,
}

pub(crate) async fn insert_last_proof_time(
    db: &mut AsyncPgConnection,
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
