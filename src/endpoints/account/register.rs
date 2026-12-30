use crate::AppState;
use crate::db::PendingEmailKind;
use crate::db::schema::passkey_whitelist;
use crate::db::schema::pending_email;
use crate::endpoints::{found_redirect, SameOrigin};
use crate::endpoints::message;
use crate::endpoints::secure_cookies;
use anyhow::Context as _;
use askama::Template as _;
use axum::Form;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum_extra::extract::PrivateCookieJar;
use axum_extra::extract::cookie::Cookie;
use axum_extra::extract::cookie::SameSite;
use core::ops::Add as _;
use diesel::ExpressionMethods as _;
use diesel::Insertable;
use diesel::QueryDsl as _;
use diesel::dsl::exists;
use diesel_async::AsyncConnection as _;
use diesel_async::RunQueryDsl as _;
use hmac::Hmac;
use hmac::KeyInit as _;
use hmac::Mac as _;
use rand::distr::Distribution as _;
use rand::distr::Uniform;
use rand::seq::IndexedRandom as _;
use serde::Deserialize;
use serde::Serialize;
use sha2::Sha256;

fn register_email_body(
    issuer: &url::Url,
    given_name: &str,
    otp: &str,
    token: uuid::Uuid,
) -> anyhow::Result<String> {
    #[derive(askama::Template)]
    #[template(path = "register.html")]
    struct RegisterTemplate<'o> {
        given_name: &'o str,
        issuer: &'o str,
        otp: &'o str,
        token_link: &'o str,
    }

    #[expect(clippy::expect_used, reason = "valid by inspection")]
    RegisterTemplate {
        given_name,
        issuer: issuer.as_str(),
        otp,
        token_link: issuer
            .join(&format!("/register/confirm?token={}", token.simple()))
            .expect("this is clearly a valid path")
            .as_str(),
    }
    .render()
    .context("create email text")
}

fn email_id_cookie_name(state: &AppState) -> &'static str {
    if secure_cookies(state) {
        "__Host-email_id"
    } else {
        "email_id"
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct RegisterForm {
    email: String,
    given_name: String,
    family_name: String,
}

#[axum_macros::debug_handler]
pub(super) async fn post(
    _same_origin: SameOrigin,
    State(state): State<AppState>,
    mut cookies: PrivateCookieJar,
    Form(form): Form<RegisterForm>,
) -> crate::Result<Response> {
    let email = form.email.trim();
    if email.len() > 90 {
        return Ok(message(
            StatusCode::BAD_REQUEST,
            "you should get a shorter email",
        ));
    }

    let mut db = state.db_pool.get().await.context("acquire db")?;
    let whitelisted = diesel::select(exists(
        passkey_whitelist::table.filter(passkey_whitelist::email.eq(email)),
    ))
        .get_result::<bool>(&mut db)
        .await?;

    if !whitelisted {
        return Ok(message(
            StatusCode::FORBIDDEN,
            "you are not on the whitelist",
        ));
    }

    // NB: user may already be registered, this will be checked when they confirm their email

    #[derive(Debug, Insertable)]
    #[diesel(table_name = pending_email)]
    struct PendingEmailInsert<'o> {
        // allow postgres default
        // id: uuid::Uuid,
        email: &'o str,
        kind: PendingEmailKind,
        given_name: &'o str,
        family_name: &'o str,
        otp_hash: &'o [u8],
        expires: time::OffsetDateTime,
    }

    impl<'o> PendingEmailInsert<'o> {
        fn new(
            state: &AppState,
            email: &'o str,
            kind: PendingEmailKind,
            given_name: &'o str,
            family_name: &'o str,
            otp_hash: &'o [u8],
        ) -> Self {
            Self {
                email,
                kind,
                given_name,
                family_name,
                otp_hash,
                expires: time::OffsetDateTime::now_utc().add(state.email_ttl),
            }
        }
    }

    const BIRD_LEFT: &[&str] = const {
        let l = include_str::include_lines!("../../../rsrc/bird_left.txt");
        assert!(!l.is_empty(), "bird word list is empty");
        l
    };
    const BIRD_RIGHT: &[&str] = const {
        let r = include_str::include_lines!("../../../rsrc/bird_right.txt");
        assert!(!r.is_empty(), "bird word list is empty");
        r
    };

    #[expect(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "word lists are checked to be non-empty, uniform dist can be checked by inspection"
    )]
    let otp = {
        let mut rng = rand::rng();
        format!(
            "{}-{}-{}",
            BIRD_LEFT.choose(&mut rng).unwrap(),
            BIRD_RIGHT.choose(&mut rng).unwrap(),
            Uniform::new(0, 100)
                .expect("0..100 is a valid uniform dist")
                .sample(&mut rng)
        )
    };

    let otp_hash = {
        #[expect(clippy::unwrap_used, reason = "hmac key size is variable")]
        let mut digest = Hmac::<Sha256>::new_from_slice(&state.hmac_secret).unwrap();
        digest.update(otp.as_ref());

        digest.finalize().into_bytes()
    };

    let Ok(email_id) = db
        .transaction(async |mut txn| {
            let (email_id, email_token) = diesel::insert_into(pending_email::table)
                .values(PendingEmailInsert::new(
                    &state,
                    email,
                    PendingEmailKind::Register,
                    &form.given_name,
                    &form.family_name,
                    otp_hash.as_ref(),
                ))
                .returning((pending_email::id, pending_email::link_token))
                .get_result::<(uuid::Uuid, uuid::Uuid)>(&mut txn)
                .await?;

            #[derive(Debug, Serialize)]
            struct SendEmailBody<'s> {
                to: &'s str,
                from: &'s str,
                subject: &'s str,
                html: &'s str,
            }

            let r = state
                .http
                .post(format!(
                    "https://api.cloudflare.com/client/v4/accounts/{}/email/sending/send",
                    state.cloudflare_account_id.simple()
                ))
                .bearer_auth(&state.cloudflare_api_token)
                .json(&SendEmailBody {
                    to: &form.email,
                    from: &state.email_from_address,
                    subject: &format!("{}: Verify your email", {
                        #[expect(clippy::unwrap_used, reason = "verified at setup")]
                        state.issuer.host_str().unwrap()
                    }),
                    html: &register_email_body(&state.issuer, &form.given_name, &otp, email_token)?,
                })
                .send()
                .await?
                .error_for_status()?;

            anyhow::Ok(email_id)
        })
        .await
    else {
        return Ok(message(
            StatusCode::INTERNAL_SERVER_ERROR,
            "couldn't send your email, for some reason",
        ));
    };

    cookies = cookies.add({
        let mut cookie = Cookie::new(email_id_cookie_name(&state), email_id.simple().to_string());
        cookie.set_http_only(true);

        cookie.set_same_site(SameSite::Lax);
        if secure_cookies(&state) {
            cookie.set_path("/");
            cookie.set_secure(true);
        } else {
            cookie.set_path("/account");
        }
        cookie
    });

    Ok(found_redirect("/register/confirm", Some(cookies)))
}