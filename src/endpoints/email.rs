use crate::AppState;
use crate::db::PendingEmailKind;
use crate::db::schema::pending_email;
use crate::endpoints::SameOrigin;
use crate::endpoints::WithStatusCode as _;
use crate::endpoints::cookie::PendingEmailId;
use crate::endpoints::cookie::UuidInCookie;
use anyhow::Context as _;
use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::routing::post;
use diesel::ExpressionMethods as _;
use diesel::OptionalExtension as _;
use diesel::QueryDsl as _;
use diesel_async::RunQueryDsl as _;
use serde::Serialize;

#[axum_macros::debug_handler]
async fn get_email(
    State(state): State<AppState>,
    _: SameOrigin,
    email_id: UuidInCookie<PendingEmailId>,
) -> crate::Result<impl IntoResponse> {
    let mut db = state.db_pool.get().await.context("acquire db")?;

    const NOT_FOUND_MESSAGE: &str = "you have no pending email, or it was already answered";

    let email_id = email_id
        .value
        .context(NOT_FOUND_MESSAGE)
        .with_status_code(StatusCode::UNAUTHORIZED)?;

    let (email, kind, successfully_consumed) = pending_email::table
        .select((
            pending_email::email,
            pending_email::kind,
            pending_email::successfully_consumed,
        ))
        .filter(pending_email::id.eq(email_id))
        .get_result::<(String, PendingEmailKind, bool)>(&mut db)
        .await
        .optional()
        .context("db call failed")?
        .context(NOT_FOUND_MESSAGE)
        .with_status_code(StatusCode::UNAUTHORIZED)?;

    #[derive(Debug, Serialize)]
    struct GetEmailResponse<'o> {
        email: &'o str,
        kind: PendingEmailKind,
        successfully_consumed: bool,
    }

    Ok(Json(&GetEmailResponse {
        email: &email,
        kind,
        successfully_consumed,
    })
    .into_response())
}

pub(super) mod generate {}

mod submit {
    use crate::AppState;
    use crate::db::PendingEmailKind;
    use crate::db::find_or_create_user;
    use crate::db::schema::passkey_whitelist;
    use crate::db::schema::pending_email;
    use crate::db::schema::user_;
    use crate::endpoints::NOT_WHITELISTED;
    use crate::endpoints::SameOrigin;
    use crate::endpoints::WithStatusCode as _;
    use crate::endpoints::cookie::BrowserId;
    use crate::endpoints::cookie::PendingEmailId;
    use crate::endpoints::cookie::SessionCookie;
    use crate::endpoints::cookie::UuidInCookie;
    use crate::endpoints::oidc::authorize::oauth_email_allowed;
    use crate::endpoints::response::found_redirect;
    use crate::endpoints::response::message;
    use crate::model::AccountProvenance;
    use crate::model::AuthCode;
    use crate::model::Session;
    use crate::model::SimpleUuidBuf;
    use crate::model::UserId;
    use anyhow::Context as _;
    use axum::Form;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::response::IntoResponse as _;
    use axum::response::Response;
    use axum_extra::extract::PrivateCookieJar;
    use diesel::BoolExpressionMethods as _;
    use diesel::ExpressionMethods as _;
    use diesel::HasQuery;
    use diesel::OptionalExtension as _;
    use diesel::QueryDsl as _;
    use diesel::SelectableHelper as _;
    use diesel::dsl::exists;
    use diesel_async::AsyncConnection as _;
    use diesel_async::RunQueryDsl as _;
    use hmac::Hmac;
    use hmac::KeyInit as _;
    use hmac::Mac as _;
    use serde::Deserialize;
    use sha2::Sha256;
    use std::ops::Add as _;
    use std::sync::Arc;

    const MAX_OTP_ATTEMPTS: i64 = 5;
    const GOOGLE_FREE_SCOPE: &str = "openid email profile";

    #[derive(Debug, HasQuery)]
    #[diesel(table_name = pending_email)]
    struct PendingEmailBaseSelect {
        email: String,
        kind: PendingEmailKind,
        backing_oauth_state_id: Option<uuid::Uuid>,
        browser_id: uuid::Uuid,
        attempt_no: i64,
        successfully_consumed: bool,
        #[diesel(select_expression = pending_email::expires.lt(diesel::dsl::now))]
        expired: bool,
    }

    #[derive(Debug, Deserialize)]
    pub(crate) struct PostOtpForm {
        otp: String,
    }

    fn account_display_name(given_name: &str, family_name: Option<&str>) -> String {
        match family_name.map(str::trim).filter(|name| !name.is_empty()) {
            Some(family_name) => format!("{given_name} {family_name}"),
            None => given_name.to_owned(),
        }
    }

    async fn delete_pending_email(
        db: &mut diesel_async::AsyncPgConnection,
        email_id: uuid::Uuid,
    ) -> anyhow::Result<()> {
        diesel::delete(pending_email::table.filter(pending_email::id.eq(email_id)))
            .execute(db)
            .await
            .context("delete pending email")?;
        Ok(())
    }

    #[derive(Debug)]
    enum EmailAttemptKind {
        Otp { otp: String },
        Link { token: uuid::Uuid },
    }

    async fn handle_email_attempt(
        state: &AppState,
        mut cookies: PrivateCookieJar,
        attempt_kind: EmailAttemptKind,
        email_id: UuidInCookie<PendingEmailId>,
        browser_id: UuidInCookie<BrowserId>,
    ) -> crate::Result<Response> {
        let email_id = email_id
            .value
            .context("you have no valid pending email")
            .with_status_code(StatusCode::UNAUTHORIZED)?;

        let mut db = state.db_pool.get().await.context("acquire db")?;

        let base = match &attempt_kind {
            EmailAttemptKind::Otp { otp } => {
                let (base, expected_otp_hash) = pending_email::table
                    .select((PendingEmailBaseSelect::as_select(), pending_email::otp_hash))
                    .filter(pending_email::id.eq(email_id))
                    .get_result::<(PendingEmailBaseSelect, Vec<u8>)>(&mut db)
                    .await
                    .optional()
                    .context("cannot query db")?
                    .context("you have no valid pending email")
                    .with_status_code(StatusCode::UNAUTHORIZED)?;

                #[expect(clippy::unwrap_used, reason = "hmac key size is variable")]
                let mut mac = Hmac::<Sha256>::new_from_slice(&state.hmac_secret).unwrap();
                mac.update(otp.as_bytes());

                let Ok(()) = mac.verify_slice(&expected_otp_hash) else {
                    let _ = diesel::update(pending_email::table)
                        .set(pending_email::attempt_no.eq(pending_email::attempt_no.add(1)))
                        .filter(pending_email::id.eq(email_id))
                        .returning(pending_email::attempt_no)
                        .get_result::<i64>(&mut db)
                        .await;

                    return Ok(message(
                        StatusCode::FORBIDDEN,
                        "wrong OTP, try again (you have limited attempts)",
                    ));
                };

                if base.attempt_no >= MAX_OTP_ATTEMPTS {
                    delete_pending_email(&mut db, email_id).await?;
                    return Ok(message(
                        StatusCode::FORBIDDEN,
                        "too many wrong answers; request another email",
                    ));
                }
                base
            }
            EmailAttemptKind::Link { token } => {
                let (base, link_token) = pending_email::table
                    .select((
                        PendingEmailBaseSelect::as_select(),
                        pending_email::link_token,
                    ))
                    .filter(pending_email::id.eq(email_id))
                    .get_result::<(PendingEmailBaseSelect, uuid::Uuid)>(&mut db)
                    .await
                    .optional()
                    .context("cannot query db")?
                    .context("you have no valid pending email")
                    .with_status_code(StatusCode::UNAUTHORIZED)?;

                if token != &link_token {
                    return Ok(message(
                        StatusCode::FORBIDDEN,
                        "this email is no longer valid",
                    ));
                }

                base
            }
        };

        if Some(base.browser_id) != browser_id.value {
            return Ok(message(StatusCode::FORBIDDEN, "nice csrf"));
        }

        if base.expired {
            delete_pending_email(&mut db, email_id).await?;
            return Ok(message(
                StatusCode::FORBIDDEN,
                "this email has expired; request another one, if you dare",
            ));
        }

        if base.successfully_consumed {
            return Ok(message(
                StatusCode::CONFLICT,
                "someone has already consumed this email",
            ));
        }

        if !diesel::select(exists(
            passkey_whitelist::table.filter(passkey_whitelist::email.eq(&base.email)),
        ))
        .get_result::<bool>(&mut db)
        .await
        .context("recheck passkey whitelist")?
        {
            return Ok(message(StatusCode::FORBIDDEN, "not whitelisted anymore"));
        }

        const OAUTH_EXPIRED: &str = "this oauth login has expired, start again";

        let opt_oauth_state = if base.kind == PendingEmailKind::SignInOauth {
            let Some(oauth_state_id) = base.backing_oauth_state_id else {
                return Ok(message(StatusCode::BAD_REQUEST, "where'd your state go?"));
            };
            let Some(backing_state) = state.backing_oauth_states.get(&oauth_state_id).await else {
                return Ok(message(StatusCode::BAD_REQUEST, OAUTH_EXPIRED));
            };
            if browser_id.value != Some(backing_state.browser_id) {
                return Ok(message(StatusCode::FORBIDDEN, "nice csrf"));
            }
            Some((oauth_state_id, backing_state))
        } else {
            None
        };

        // all paths up to this point redirect the submitting page forward
        // but a clicked link and oauth specifically needs to continue in the previously opened "waiting for email..." tab
        // this is so that e.g. popups still play nicely
        let continue_in_previous_tab = matches!(attempt_kind, EmailAttemptKind::Link { .. })
            && base.kind == PendingEmailKind::SignInOauth;

        #[derive(Debug)]
        struct ConsumedEmail {
            email: String,
            given_name: String,
            family_name: Option<String>,
            user_id: UserId,
        }

        #[derive(Debug)]
        enum ConsumeError {
            ProofGone,
            UserGone,
            Other(anyhow::Error),
        }

        impl<E> From<E> for ConsumeError
        where
            E: Into<anyhow::Error>,
        {
            fn from(value: E) -> Self {
                Self::Other(value.into())
            }
        }

        #[derive(Debug, HasQuery)]
        #[diesel(table_name = pending_email)]
        struct SelectEmail {
            email: String,
            given_name: String,
            family_name: Option<String>,
        }

        let consumed = match db
            .transaction(async |mut txn| {
                let Some(selected) = (if continue_in_previous_tab {
                    diesel::update(
                        pending_email::table.filter(
                            pending_email::id
                                .eq(email_id)
                                .and(pending_email::successfully_consumed.eq(false)),
                        ),
                    )
                    .set(pending_email::successfully_consumed.eq(true))
                    .returning(SelectEmail::as_select())
                    .get_result::<SelectEmail>(&mut txn)
                    .await
                    .optional()
                    .context("retain oauth login proof")?
                } else {
                    diesel::delete(pending_email::table.filter(pending_email::id.eq(email_id)))
                        .returning(SelectEmail::as_select())
                        .get_result::<SelectEmail>(&mut txn)
                        .await
                        .optional()
                        .context("consume proof")?
                }) else {
                    return Err(ConsumeError::ProofGone);
                };

                match base.kind {
                    PendingEmailKind::Register => {
                        diesel::delete(
                            pending_email::table.filter(
                                pending_email::email
                                    .eq(&selected.email)
                                    .and(pending_email::kind.eq(PendingEmailKind::Register)),
                            ),
                        )
                        .execute(&mut txn)
                        .await
                        .context("invalidate other registration proofs")?;

                        let (user_id, stored_given_name, stored_family_name) =
                            find_or_create_user!(
                                &mut txn,
                                AccountProvenance::Local,
                                &selected.email,
                                &selected.given_name,
                                selected.family_name.as_deref(),
                                (user_::id, user_::given_name, user_::family_name),
                            )
                            .await
                            .context("find or create user")?;

                        Ok(ConsumedEmail {
                            email: selected.email,
                            given_name: stored_given_name,
                            family_name: stored_family_name,
                            user_id: UserId(user_id),
                        })
                    }
                    PendingEmailKind::SignInStandalone
                    | PendingEmailKind::Manage
                    | PendingEmailKind::SignInOauth => {
                        // these could come from the email table, but suppose the user changed their name in the meantime
                        let Some((user_id, given_name, family_name)) = user_::table
                            .select((user_::id, user_::given_name, user_::family_name))
                            .filter(user_::email.eq(&selected.email))
                            .get_result::<(uuid::Uuid, String, Option<String>)>(&mut txn)
                            .await
                            .optional()?
                        else {
                            return Err(ConsumeError::UserGone);
                        };

                        Ok(ConsumedEmail {
                            email: selected.email,
                            given_name,
                            family_name,
                            user_id: UserId(user_id),
                        })
                    }
                }
            })
            .await
        {
            Ok(c) => c,
            Err(ConsumeError::Other(_)) => {
                return Ok(message(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "registration did not finish, you may try again",
                ));
            }
            Err(ConsumeError::ProofGone) => {
                return Ok(message(
                    StatusCode::CONFLICT,
                    "someone has already consumed this email",
                ));
            }
            Err(ConsumeError::UserGone) => {
                return Ok(message(
                    StatusCode::BAD_REQUEST,
                    "there is no user account by this email (was it deleted?)",
                ));
            }
        };

        // couldn't check this earlier without consumed email info
        if let Some((_, backing_state)) = &opt_oauth_state
        && !oauth_email_allowed(&mut db, &backing_state.client_id, &consumed.email).await?
        // if continue in previous tab, we will check this later
        && !continue_in_previous_tab
        {
            return Ok(message(StatusCode::FORBIDDEN, NOT_WHITELISTED));
        }

        drop(db);

        let oauth_backing_state = if continue_in_previous_tab {
            None
        } else if let Some((oauth_state_id, _)) = opt_oauth_state {
            let Some(backing_state) = state.backing_oauth_states.remove(&oauth_state_id).await
            else {
                return Ok(message(StatusCode::BAD_REQUEST, OAUTH_EXPIRED));
            };
            Some(backing_state)
        } else {
            None
        };

        let session_id = uuid::Uuid::new_v4();
        let session = Arc::new(Session {
            user_id: consumed.user_id,
            browser_id: base.browser_id,
            email: Arc::from(consumed.email),
            email_verified: true,
            name: Arc::from(account_display_name(
                &consumed.given_name,
                consumed.family_name.as_deref(),
            )),
            given_name: Some(Arc::from(consumed.given_name)),
            family_name: consumed.family_name.map(Arc::from),
            picture: None,
            locale: None,
            scope: if let Some((_, backing_state)) = &opt_oauth_state {
                backing_state.scope.clone()
            } else {
                Arc::from(GOOGLE_FREE_SCOPE)
            },
            google_access_token: None,
            has_google_grant: false,
            google_token_expiry: None,
        });

        state
            .last_proof_time
            .insert(
                (consumed.user_id.0, base.browser_id),
                time::UtcDateTime::now(),
            )
            .await;
        state.sessions.insert(session_id, session.clone()).await;

        let mut cookie = UuidInCookie::<SessionCookie>::make(state, session_id);
        cookie.set_expires(time::OffsetDateTime::now_utc().add(state.session_ttl));
        cookies = cookies.add(cookie);
        if !continue_in_previous_tab {
            cookies = cookies.remove(UuidInCookie::<PendingEmailId>::remove(state));
        } else {
            return Ok((
                cookies,
                message(
                    StatusCode::OK,
                    "Success. Reload the original tab to continue signing in.",
                ),
            )
                .into_response());
        }

        if let Some(backing_state) = oauth_backing_state {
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
            return Ok(found_redirect(String::from(redirect_url), Some(cookies)));
        }

        let mut response = found_redirect(
            match base.kind {
                PendingEmailKind::Manage => {
                    todo!("management page url")
                }
                PendingEmailKind::Register | PendingEmailKind::SignInStandalone => "/",
                PendingEmailKind::SignInOauth => unreachable!("already diverged"),
            },
            Some(cookies),
        );
        *response.status_mut() = StatusCode::SEE_OTHER;
        Ok(response)
    }

    #[axum_macros::debug_handler]
    pub(super) async fn post_otp(
        State(state): State<AppState>,
        _: SameOrigin,
        cookies: PrivateCookieJar,
        email_id: UuidInCookie<PendingEmailId>,
        browser_id: UuidInCookie<BrowserId>,
        Form(body): Form<PostOtpForm>,
    ) -> crate::Result<Response> {
        handle_email_attempt(
            &state,
            cookies,
            EmailAttemptKind::Otp { otp: body.otp },
            email_id,
            browser_id,
        )
        .await
    }

    #[derive(Debug, Deserialize)]
    pub(super) struct PostLinkForm {
        token: uuid::Uuid,
    }

    #[axum_macros::debug_handler]
    pub(super) async fn post_link(
        State(state): State<AppState>,
        _: SameOrigin,
        cookies: PrivateCookieJar,
        email_id: UuidInCookie<PendingEmailId>,
        browser_id: UuidInCookie<BrowserId>,
        Form(body): Form<PostLinkForm>,
    ) -> crate::Result<Response> {
        handle_email_attempt(
            &state,
            cookies,
            EmailAttemptKind::Link { token: body.token },
            email_id,
            browser_id,
        )
        .await
    }
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(get_email))
        .route("/otp", post(submit::post_otp))
        .route("/link/submit", post(submit::post_link))
}
