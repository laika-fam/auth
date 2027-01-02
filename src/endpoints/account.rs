//! login independent of OIDC (but can share sessions)

use crate::AppState;
use crate::db::PendingEmailKind;
use crate::db::schema::last_proof_time;
use crate::db::schema::local_whitelist;
use crate::db::schema::session;
use crate::db::schema::user_;
use crate::endpoints::NOT_WHITELISTED;
use crate::endpoints::SIGN_IN_UNAVAILABLE;
use crate::endpoints::SameOrigin;
use crate::endpoints::WithStatusCode as _;
use crate::endpoints::callback::goog::goog_authorize_url;
use crate::endpoints::callback::standalone_email_allowed;
use crate::endpoints::cookie::BrowserId;
use crate::endpoints::cookie::GoogState;
use crate::endpoints::cookie::SessionCookie;
use crate::endpoints::cookie::UuidInCookie;
use crate::endpoints::email;
use crate::endpoints::response::found_redirect;
use crate::endpoints::response::message;
use anyhow::Context as _;
use anyhow::anyhow;
use axum::Form;
use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::HeaderValue;
use axum::http::StatusCode;
use axum::http::header::CACHE_CONTROL;
use axum::response::IntoResponse;
use axum::response::Response;
use axum::routing::get;
use axum::routing::post;
use axum_extra::extract::PrivateCookieJar;
use diesel::BoolExpressionMethods as _;
use diesel::ExpressionMethods as _;
use diesel::OptionalExtension as _;
use diesel::QueryDsl as _;
use diesel::dsl::exists;
use diesel::dsl::now;
use diesel_async::RunQueryDsl as _;
use serde::Deserialize;

#[axum_macros::debug_handler]
async fn get_session(State(state): State<AppState>, sess: UuidInCookie<SessionCookie>) -> Response {
    #[derive(serde::Serialize)]
    struct SessionInfo {
        name: Box<str>,
        email: Box<str>,
    }

    if let Some(sess_id) = sess.value
        && let Ok(mut db) = state.db_pool.get().await
        && let Ok(Some(session)) = crate::model::Session::get(&mut db, sess_id).await
    {
        let mut response = Json(SessionInfo {
            name: session.name,
            email: session.email,
        })
        .into_response();
        response.headers_mut().insert(
            CACHE_CONTROL,
            const { HeaderValue::from_static("no-store") },
        );
        return response;
    }

    message(StatusCode::UNAUTHORIZED, "not signed in")
}

#[axum_macros::debug_handler]
async fn post_goog(
    State(state): State<AppState>,
    _: SameOrigin,
    mut cookies: PrivateCookieJar,
) -> crate::Result<impl IntoResponse> {
    let state_id = uuid::Uuid::new_v4();
    let url = goog_authorize_url(&state, state_id, None);
    let mut db = state.db_pool.get().await.context("db down?")?;
    crate::model::insert_standalone_goog_state(
        &mut db,
        state_id,
        None,
        state.backing_oauth_state_ttl,
    )
    .await?;
    drop(db);

    cookies = cookies.add(UuidInCookie::<GoogState>::make(&state, state_id));
    let mut response = found_redirect(String::from(url), Some(cookies));
    *response.status_mut() = StatusCode::SEE_OTHER;

    Ok(response)
}

#[derive(Debug, Deserialize)]
struct SignInEmailForm {
    email: String,
}

#[axum_macros::debug_handler]
async fn post_email(
    _: SameOrigin,
    State(state): State<AppState>,
    cookies: PrivateCookieJar,
    Form(form): Form<SignInEmailForm>,
) -> impl IntoResponse {
    let mut db = state.db_pool.get().await.context("db down?")?;

    let email_trimmed = form.email.trim();

    let Some((given_name, family_name)) = user_::table
        .select((user_::given_name, user_::family_name))
        .filter(user_::email.eq(email_trimmed))
        .get_result::<(String, Option<String>)>(&mut db)
        .await
        .optional()
        .context("can't look up accounts")?
    else {
        return Ok(message(StatusCode::FORBIDDEN, SIGN_IN_UNAVAILABLE));
    };

    if !diesel::select(exists(
        local_whitelist::table.filter(local_whitelist::email.eq(email_trimmed)),
    ))
    .get_result::<bool>(&mut db)
    .await
    .context("check local whitelist")?
    {
        return Ok(message(StatusCode::FORBIDDEN, SIGN_IN_UNAVAILABLE));
    }

    if !standalone_email_allowed(&mut db, email_trimmed).await? {
        return Ok(message(StatusCode::FORBIDDEN, NOT_WHITELISTED));
    }

    email::generate::make_and_send(
        &state,
        db,
        cookies,
        PendingEmailKind::SignInStandalone,
        email_trimmed,
        &given_name,
        family_name.as_deref(),
        None,
        "/sign-in",
    )
    .await
}

#[derive(Debug, Deserialize)]
struct RegisterForm {
    email: String,
    given_name: String,
    family_name: String,
}

#[axum_macros::debug_handler]
async fn post_register(
    _: SameOrigin,
    State(state): State<AppState>,
    cookies: PrivateCookieJar,
    Form(form): Form<RegisterForm>,
) -> impl IntoResponse {
    let mut db = state.db_pool.get().await.context("db down?")?;

    let email_trimmed = form.email.trim();
    let whitelisted = diesel::select(exists(
        local_whitelist::table.filter(local_whitelist::email.eq(email_trimmed)),
    ))
    .get_result::<bool>(&mut db)
    .await?;

    if !whitelisted {
        return Ok(message(
            StatusCode::FORBIDDEN,
            "you are not on the whitelist",
        ));
    }

    email::generate::make_and_send(
        &state,
        db,
        cookies,
        PendingEmailKind::Register,
        email_trimmed,
        &form.given_name,
        Some(&form.family_name),
        None,
        "/register/confirm",
    )
    .await
}

#[axum_macros::debug_handler]
async fn get_manage_status(
    _: SameOrigin,
    State(state): State<AppState>,
    browser_id: UuidInCookie<BrowserId>,
    session_id: UuidInCookie<SessionCookie>,
) -> crate::Result<impl IntoResponse> {
    let Some((browser_id, session_id)) = browser_id.value.zip(session_id.value) else {
        return Err(anyhow!("something is missing, please sign in"))
            .with_status_code(StatusCode::UNAUTHORIZED);
    };

    let mut db = state.db_pool.get().await.context("db down?")?;

    let can_manage_until = last_proof_time::table
        .inner_join(user_::table.inner_join(session::table))
        .select(last_proof_time::expires)
        .filter(
            last_proof_time::browser_id
                .eq(browser_id)
                .and(session::id.eq(session_id))
                .and(last_proof_time::expires.gt(now)),
        )
        .get_result::<time::OffsetDateTime>(&mut db)
        .await
        .optional()?;

    Ok(Json(can_manage_until.map(crate::serde::Rfc3339)))
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/session", get(get_session))
        .route("/sign-in/goog", post(post_goog))
        .route("/sign-in/email", post(post_email))
        .route("/register", post(post_register))
        .route("/manage/status", get(get_manage_status))
}
