use crate::AppState;
use axum::Router;
use axum::routing::post;

const UNKNOWN_STATE: &str = "i don't recognize that state";

mod goog {
    use crate::AppState;
    use crate::endpoints::callback::goog::goog_authorize_url;
    use crate::endpoints::cookie::BrowserId;
    use crate::endpoints::cookie::UuidInCookie;
    use crate::endpoints::oidc::login::choice::UNKNOWN_STATE;
    use crate::endpoints::response::found_redirect;
    use crate::endpoints::same_origin;
    use crate::model::BackingOauthState;
    use axum::Form;
    use axum::extract::State;
    use axum::http::HeaderMap;
    use axum::response::IntoResponse as _;
    use axum::response::Response;
    use axum_extra::extract::PrivateCookieJar;
    use reqwest::StatusCode;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    pub(super) struct GoogForm {
        state: uuid::Uuid,
    }

    #[axum_macros::debug_handler]
    pub(super) async fn post(
        State(state): State<AppState>,
        headers: HeaderMap,
        cookies: PrivateCookieJar,
        Form(form): Form<GoogForm>,
    ) -> Response {
        if !same_origin(&headers, &state.issuer) {
            return (StatusCode::FORBIDDEN, "csrf").into_response();
        }
        let Ok(mut db) = state.db_pool.get().await else {
            return (StatusCode::INTERNAL_SERVER_ERROR, "db down?").into_response();
        };
        let Ok(backing_state) = BackingOauthState::get(&mut db, form.state).await else {
            return (StatusCode::INTERNAL_SERVER_ERROR, "db down?").into_response();
        };
        drop(db);
        if let Some(backing_state) = backing_state
            && backing_state.reconsent_for.is_none()
            && UuidInCookie::<BrowserId>::from_jar(&state, &cookies).value
                == Some(backing_state.browser_id)
        {
            return found_redirect(
                String::from(goog_authorize_url(&state, form.state, None)),
                Some(cookies),
            );
        }
        (StatusCode::BAD_REQUEST, UNKNOWN_STATE).into_response()
    }
}

mod email {
    use crate::AppState;
    use crate::db::PendingEmailKind;
    use crate::db::schema::local_whitelist;
    use crate::db::schema::user_;
    use crate::endpoints::SIGN_IN_UNAVAILABLE;
    use crate::endpoints::cookie::BrowserId;
    use crate::endpoints::cookie::UuidInCookie;
    use crate::endpoints::email;
    use crate::endpoints::oidc::login::choice::UNKNOWN_STATE;
    use crate::endpoints::oidc::oauth_email_allowed;
    use crate::endpoints::response::message;
    use crate::endpoints::same_origin;
    use crate::model::BackingOauthState;
    use anyhow::Context as _;
    use axum::Form;
    use axum::extract::State;
    use axum::http::HeaderMap;
    use axum::http::StatusCode;
    use axum::response::Response;
    use axum_extra::extract::PrivateCookieJar;
    use diesel::ExpressionMethods as _;
    use diesel::OptionalExtension as _;
    use diesel::QueryDsl as _;
    use diesel::dsl::exists;
    use diesel_async::RunQueryDsl as _;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    pub(super) struct PostEmailForm {
        email: String,
        state: uuid::Uuid,
    }

    #[axum_macros::debug_handler]
    pub(super) async fn post(
        State(state): State<AppState>,
        headers: HeaderMap,
        cookies: PrivateCookieJar,
        Form(form): Form<PostEmailForm>,
    ) -> crate::Result<Response> {
        if !same_origin(&headers, &state.issuer) {
            return Ok(message(StatusCode::FORBIDDEN, "csrf"));
        }

        let mut db = state.db_pool.get().await.context("db down?")?;
        let Some(backing_state) = BackingOauthState::get(&mut db, form.state).await? else {
            return Ok(message(StatusCode::BAD_REQUEST, UNKNOWN_STATE));
        };
        if backing_state.reconsent_for.is_some()
            || UuidInCookie::<BrowserId>::from_jar(&state, &cookies).value
                != Some(backing_state.browser_id)
        {
            return Ok(message(StatusCode::BAD_REQUEST, UNKNOWN_STATE));
        }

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

        if !oauth_email_allowed(&mut db, &backing_state.client_id, email_trimmed).await? {
            return Ok(message(
                StatusCode::FORBIDDEN,
                "you are not whitelisted for this service",
            ));
        }

        email::generate::make_and_send(
            &state,
            db,
            cookies,
            PendingEmailKind::SignInOauth,
            email_trimmed,
            &given_name,
            family_name.as_deref(),
            Some(form.state),
            "/oidc/choose",
        )
        .await
    }
}

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/goog", post(goog::post))
        .route("/email", post(email::post))
}
