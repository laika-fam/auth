use crate::AppState;
use crate::db::schema::google_grant;
use crate::db::schema::local_whitelist;
use crate::db::schema::refresh_token;
use crate::endpoints::NOT_WHITELISTED;
use crate::endpoints::callback::goog::fetch_userinfo;
use crate::endpoints::callback::goog::refresh_stored_grant;
use crate::endpoints::oidc::get_client_groups;
use crate::endpoints::oidc::oauth_email_allowed;
use crate::endpoints::response::token_error;
use crate::model::AccessToken;
use crate::model::UserId;
use axum::Form;
use axum::Json;
use axum::extract::State;
use axum::http::HeaderValue;
use axum::http::Response;
use axum::http::StatusCode;
use axum::response::IntoResponse as _;
use base64::Engine as _;
use core::ops::Add as _;
use diesel::BoolExpressionMethods as _;
use diesel::ExpressionMethods as _;
use diesel::HasQuery;
use diesel::Insertable;
use diesel::QueryDsl as _;
use diesel::SelectableHelper as _;
use diesel::dsl::exists;
use diesel_async::RunQueryDsl as _;
use serde::Deserialize;
use serde::Serialize;
use sha2::Digest as _;
use std::sync::Arc;

const BASE64_ENGINE: base64::engine::GeneralPurpose =
    base64::engine::general_purpose::URL_SAFE_NO_PAD;

#[derive(Debug, Deserialize)]
#[serde(tag = "grant_type")]
#[serde(rename_all = "snake_case")]
pub(crate) enum TokenExchangeBody {
    AuthorizationCode {
        #[serde(with = "uuid::serde::simple")]
        code: uuid::Uuid,
        redirect_uri: url::Url,
        client_id: Option<Box<str>>,
        code_verifier: Box<str>,
    },
    RefreshToken {
        #[serde(with = "uuid::serde::simple")]
        refresh_token: uuid::Uuid,
        client_id: Option<Box<str>>,
    },
}

#[derive(Debug, Serialize)]
struct IdTokenClaims<'o> {
    sub: UserId,
    email: &'o str,
    email_verified: bool,
    name: &'o str,
    #[serde(skip_serializing_if = "Option::is_none")]
    given_name: Option<&'o str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    family_name: Option<&'o str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    picture: Option<&'o str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    locale: Option<&'o str>,
    aud: &'o str,
    iss: &'o str,
    groups: &'o [&'static str],
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<&'o str>,
    at_hash: &'o str,
    #[serde(with = "crate::serde::time_timestamp_seconds")]
    iat: time::Timestamp,
    #[serde(with = "crate::serde::time_timestamp_seconds")]
    exp: time::Timestamp,
}

struct IssuedIdentity<'o> {
    user_id: UserId,
    email: &'o str,
    email_verified: bool,
    name: &'o str,
    given_name: Option<&'o str>,
    family_name: Option<&'o str>,
    picture: Option<&'o str>,
    locale: Option<&'o str>,
    client_id: &'o str,
    nonce: Option<&'o str>,
}

fn issue_id_token(
    state: &AppState,
    identity: &IssuedIdentity<'_>,
    groups: &[&'static str],
    access_token: &str,
    issued_at: time::UtcDateTime,
    expires_at: time::UtcDateTime,
) -> Result<String, Response<axum::body::Body>> {
    let digest = sha2::Sha256::digest(access_token.as_bytes());
    let access_token_hash = BASE64_ENGINE.encode(&digest[..16]);

    jsonwebtoken::encode(
        &{
            let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
            header.kid = Some(state.keys.key_id.to_string());
            header
        },
        &IdTokenClaims {
            sub: identity.user_id,
            email: identity.email,
            email_verified: identity.email_verified,
            name: identity.name,
            given_name: identity.given_name,
            family_name: identity.family_name,
            picture: identity.picture,
            locale: identity.locale,
            aud: identity.client_id,
            iss: state.issuer.as_str(),
            groups,
            nonce: identity.nonce,
            at_hash: &access_token_hash,
            iat: issued_at.into(),
            exp: expires_at.into(),
        },
        &state.keys.private.key.to_encoding_key(),
    )
    .map_err(|_| {
        token_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "could not sign id token",
        )
    })
}

#[axum_macros::debug_handler]
pub(crate) async fn post(
    State(state): State<AppState>,
    body: Result<Form<TokenExchangeBody>, axum::extract::rejection::FormRejection>,
) -> Response<axum::body::Body> {
    let Ok(Form(body)) = body else {
        return token_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "token request body is invalid",
        );
    };

    #[derive(Debug, Serialize)]
    struct CodeGrant<'o> {
        token_type: &'static str,
        #[serde(with = "uuid::serde::simple")]
        access_token: uuid::Uuid,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[serde(with = "crate::serde::option_non_nil_uuid_simple")]
        refresh_token: Option<uuid::NonNilUuid>,
        id_token: &'o str,
        expires_in: u64,
        scope: &'o str,
        google_access_token: Option<&'o str>,
        #[serde(with = "crate::serde::time_timestamp_seconds_opt")]
        google_token_expiry: Option<time::Timestamp>,
    }

    match body {
        TokenExchangeBody::AuthorizationCode {
            code,
            redirect_uri,
            client_id,
            code_verifier,
        } => {
            let Ok(mut db) = state.db_pool.get().await else {
                return token_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "db down?",
                );
            };
            let auth_code = match crate::db::take_auth_code(&mut db, code).await {
                Ok(Some(auth_code)) => auth_code,
                Ok(None) => {
                    return token_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_grant",
                        "authorization code is invalid or expired",
                    );
                }
                Err(_) => {
                    return token_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        "could not redeem authorization code",
                    );
                }
            };
            drop(db);

            if client_id.is_some_and(|i| *auth_code.client_id != *i)
                || redirect_uri != *auth_code.redirect_uri
                || *auth_code.code_challenge
                    != BASE64_ENGINE.encode(sha2::Sha256::digest(&*code_verifier))
            {
                return token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "authorization code could not be redeemed",
                );
            }

            let groups = get_client_groups(&auth_code.client_id);
            let access_token_id = uuid::Uuid::new_v4();
            let access_token_str = crate::model::SimpleUuidBuf::from(access_token_id);
            let issued_at = time::UtcDateTime::now();
            let access_token_expires_at = issued_at.add(state.access_token_ttl);

            let id_token = match issue_id_token(
                &state,
                &IssuedIdentity {
                    user_id: auth_code.session.user_id,
                    email: &auth_code.session.email,
                    email_verified: auth_code.session.email_verified,
                    name: &auth_code.session.name,
                    given_name: auth_code.session.given_name.as_deref(),
                    family_name: auth_code.session.family_name.as_deref(),
                    picture: auth_code.session.picture.as_deref(),
                    locale: auth_code.session.locale.as_deref(),
                    client_id: &auth_code.client_id,
                    nonce: auth_code.nonce.as_deref(),
                },
                groups,
                access_token_str.as_ref(),
                issued_at,
                access_token_expires_at,
            ) {
                Ok(id_token) => id_token,
                Err(response) => return response,
            };

            let refresh_token_id = {
                let Ok(mut db) = state.db_pool.get().await else {
                    return token_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        "db down?",
                    );
                };

                if crate::db::insert_access_token(
                    &mut db,
                    access_token_id,
                    &AccessToken {
                        user_id: auth_code.session.user_id,
                        email: auth_code.session.email.clone(),
                        email_verified: auth_code.session.email_verified,
                        name: auth_code.session.name.clone(),
                        given_name: auth_code.session.given_name.clone(),
                        family_name: auth_code.session.family_name.clone(),
                        picture: auth_code.session.picture.clone(),
                        locale: auth_code.session.locale.clone(),
                        groups,
                        scope: auth_code.session.scope.clone(),
                        exp: access_token_expires_at,
                    },
                    &auth_code.client_id,
                )
                .await
                .is_err()
                {
                    return token_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        "could not store access token",
                    );
                }

                #[derive(Debug, Insertable)]
                #[diesel(table_name = refresh_token)]
                struct RefreshTokenInsert<'o> {
                    user_id: uuid::Uuid,
                    email: &'o str,
                    name: &'o str,
                    picture: Option<&'o str>,
                    client_id: &'o str,
                    scope: &'o str,
                    google_grant_id: Option<uuid::Uuid>,
                    expires: time::OffsetDateTime,
                }

                match diesel::insert_into(refresh_token::table)
                    .values(RefreshTokenInsert {
                        user_id: auth_code.session.user_id.0,
                        email: &auth_code.session.email,
                        name: &auth_code.session.name,
                        picture: auth_code.session.picture.as_deref(),
                        client_id: &auth_code.client_id,
                        scope: &auth_code.session.scope,
                        google_grant_id: auth_code
                            .session
                            .has_google_grant
                            .then_some(auth_code.session.user_id.0),
                        expires: time::OffsetDateTime::now_utc().add(state.refresh_token_ttl),
                    })
                    .returning(refresh_token::id)
                    .get_result(&mut db)
                    .await
                {
                    Ok(id) => id,
                    Err(_) => {
                        return token_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "server_error",
                            "could not store refresh token",
                        );
                    }
                }
            };

            let mut response = Json(CodeGrant {
                token_type: "Bearer",
                access_token: access_token_id,
                refresh_token: uuid::NonNilUuid::new(refresh_token_id),
                id_token: &id_token,
                expires_in: state.access_token_ttl.as_secs(),
                scope: &auth_code.session.scope,
                google_access_token: auth_code.session.google_access_token.as_deref(),
                google_token_expiry: auth_code.session.google_token_expiry.map(Into::into),
            })
            .into_response();

            response.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                const { HeaderValue::from_static("no-store") },
            );
            response
        }
        TokenExchangeBody::RefreshToken {
            refresh_token,
            client_id,
        } => {
            let Ok(mut db) = state.db_pool.get().await else {
                return token_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "db down?",
                );
            };

            #[derive(Debug, HasQuery)]
            #[diesel(table_name = refresh_token)]
            struct RefreshTokenSelect {
                user_id: uuid::Uuid,
                email: String,
                name: String,
                picture: Option<String>,
                client_id: String,
                scope: String,
                google_grant_id: Option<uuid::Uuid>,
            }

            let Ok(mut refresh_token_stored) = refresh_token::table
                .select(RefreshTokenSelect::as_select())
                .filter(
                    refresh_token::id
                        .eq(refresh_token)
                        .and(refresh_token::expires.ge(diesel::dsl::now)),
                )
                .first::<RefreshTokenSelect>(&mut db)
                .await
            else {
                return token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "refresh token is invalid or expired",
                );
            };

            if client_id.is_some_and(|c| refresh_token_stored.client_id != *c) {
                return token_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "refresh token was not issued to this client",
                );
            }

            let mut new_google_access_token = None::<Arc<str>>;
            let mut new_google_token_expiry = None::<time::UtcDateTime>;
            let mut email_verified = false;
            let mut given_name = None::<String>;
            let mut family_name = None::<String>;
            let mut locale = None::<String>;

            if let Some(grant_id) = refresh_token_stored.google_grant_id {
                let Ok(stored_grant) = google_grant::table
                    .select(google_grant::refresh_token)
                    .filter(google_grant::user_id.eq(grant_id))
                    .first::<Option<String>>(&mut db)
                    .await
                else {
                    return token_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        "could not load goog grant",
                    );
                };
                drop(db);

                let fetched_at = time::UtcDateTime::now();

                let refreshed = match &stored_grant {
                    Some(google_refresh_token) => {
                        refresh_stored_grant(&state, grant_id, google_refresh_token).await
                    }
                    None => Ok(None),
                };

                let goog_resp = match refreshed {
                    Ok(Some(goog_resp)) => goog_resp,
                    Ok(None) => {
                        return token_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "goog refresh token could not be renewed",
                        );
                    }
                    // the grant may still be good, so don't tell the client to discard it
                    Err(_) => {
                        return token_error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "server_error",
                            "goog refresh token renewal failed",
                        );
                    }
                };

                match fetch_userinfo(&state.http, &goog_resp.access_token).await {
                    // bro did you change the email on your account
                    Ok(userinfo) if *userinfo.email != *refresh_token_stored.email => {
                        if let Ok(mut db) = state.db_pool.get().await {
                            let _ = diesel::delete(
                                refresh_token::table.filter(refresh_token::id.eq(refresh_token)),
                            )
                            .execute(&mut db)
                            .await;

                            let _ = diesel::update(
                                google_grant::table.filter(
                                    google_grant::user_id
                                        .eq(grant_id)
                                        .and(google_grant::refresh_token.eq(&stored_grant)),
                                ),
                            )
                            .set(google_grant::refresh_token.eq(None::<&str>))
                            .execute(&mut db)
                            .await;
                        }
                        return token_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "dumbledore asked calmly",
                        );
                    }
                    Ok(userinfo) if !userinfo.verified_email => {
                        if let Ok(mut db) = state.db_pool.get().await {
                            let _ = diesel::delete(
                                refresh_token::table.filter(refresh_token::id.eq(refresh_token)),
                            )
                            .execute(&mut db)
                            .await;
                        }
                        return token_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "set up your google account",
                        );
                    }
                    Ok(userinfo) => {
                        refresh_token_stored.name = userinfo.name.to_string();
                        refresh_token_stored.picture = userinfo.picture.map(|pic| pic.to_string());
                        email_verified = userinfo.verified_email;
                        given_name = userinfo.given_name.map(|g_name| g_name.to_string());
                        family_name = userinfo.family_name.map(|f_name| f_name.to_string());
                        locale = userinfo.locale.map(|loc| loc.to_string());
                    }
                    Err(_) => {
                        return token_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            "goog userinfo lookup failed",
                        );
                    }
                }

                new_google_access_token = Some(goog_resp.access_token);
                new_google_token_expiry = Some(
                    fetched_at.add(time::Duration::new(goog_resp.expires_in.cast_signed(), 0)),
                );

                let Ok(reacquired) = state.db_pool.get().await else {
                    return token_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        "db down?",
                    );
                };
                db = reacquired;
            } else {
                match diesel::select(exists(
                    local_whitelist::table
                        .filter(local_whitelist::email.eq(&refresh_token_stored.email)),
                ))
                .get_result::<bool>(&mut db)
                .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        let _ = diesel::delete(
                            refresh_token::table.filter(refresh_token::id.eq(refresh_token)),
                        )
                        .execute(&mut db)
                        .await;
                        return token_error(
                            StatusCode::BAD_REQUEST,
                            "invalid_grant",
                            NOT_WHITELISTED,
                        );
                    }
                    Err(_) => {
                        return token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "");
                    }
                }
            }

            match oauth_email_allowed(
                &mut db,
                &refresh_token_stored.client_id,
                &refresh_token_stored.email,
            )
            .await
            {
                Ok(true) => drop(db),
                Ok(false) => {
                    let _ = diesel::delete(
                        refresh_token::table.filter(refresh_token::id.eq(refresh_token)),
                    )
                    .execute(&mut db)
                    .await;
                    return token_error(StatusCode::BAD_REQUEST, "invalid_grant", NOT_WHITELISTED);
                }
                Err(_) => {
                    return token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "");
                }
            }

            let groups = get_client_groups(&refresh_token_stored.client_id);
            let new_access_token_id = uuid::Uuid::new_v4();
            let access_token_str = crate::model::SimpleUuidBuf::from(new_access_token_id);
            let issued_at = time::UtcDateTime::now();
            let access_token_expires_at = issued_at.add(state.access_token_ttl);

            let id_token = match issue_id_token(
                &state,
                &IssuedIdentity {
                    user_id: UserId(refresh_token_stored.user_id),
                    email: &refresh_token_stored.email,
                    email_verified,
                    name: &refresh_token_stored.name,
                    given_name: given_name.as_deref(),
                    family_name: family_name.as_deref(),
                    picture: refresh_token_stored.picture.as_deref(),
                    locale: locale.as_deref(),
                    client_id: &refresh_token_stored.client_id,
                    nonce: None,
                },
                groups,
                access_token_str.as_ref(),
                issued_at,
                access_token_expires_at,
            ) {
                Ok(id_token) => id_token,
                Err(response) => return response,
            };

            {
                let Ok(mut db) = state.db_pool.get().await else {
                    return token_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        "db down?",
                    );
                };
                if crate::db::insert_access_token(
                    &mut db,
                    new_access_token_id,
                    &AccessToken {
                        user_id: UserId(refresh_token_stored.user_id),
                        email: Arc::from(refresh_token_stored.email.clone()),
                        email_verified,
                        name: Arc::from(refresh_token_stored.name.clone()),
                        given_name: given_name.clone().map(Arc::from),
                        family_name: family_name.clone().map(Arc::from),
                        picture: refresh_token_stored.picture.clone().map(Arc::from),
                        locale: locale.clone().map(Arc::from),
                        groups,
                        scope: Arc::from(refresh_token_stored.scope.clone()),
                        exp: access_token_expires_at,
                    },
                    &refresh_token_stored.client_id,
                )
                .await
                .is_err()
                {
                    return token_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "server_error",
                        "could not store access token",
                    );
                }
            }

            let mut response = Json(CodeGrant {
                token_type: "Bearer",
                access_token: new_access_token_id,
                refresh_token: None,
                id_token: &id_token,
                expires_in: state.access_token_ttl.as_secs(),
                scope: &refresh_token_stored.scope,
                google_access_token: new_google_access_token.as_deref(),
                google_token_expiry: new_google_token_expiry.map(Into::into),
            })
            .into_response();

            response.headers_mut().insert(
                axum::http::header::CACHE_CONTROL,
                const { HeaderValue::from_static("no-store") },
            );
            response
        }
    }
}
