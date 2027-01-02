use crate::AppState;
use axum::extract::State;
use axum::http::HeaderValue;
use axum::http::Response;
use axum::http::StatusCode;
use axum::response::IntoResponse as _;
use axum_extra::TypedHeader;
use axum_extra::headers::Authorization;
use axum_extra::headers::authorization::Bearer;
use serde::Serialize;
use crate::model::AccessToken;

fn invalid_token() -> Response<axum::body::Body> {
    let mut response = StatusCode::UNAUTHORIZED.into_response();
    response.headers_mut().insert(
        axum::http::header::WWW_AUTHENTICATE,
        const { HeaderValue::from_static("Bearer error=\"invalid_token\"") },
    );
    response
}

#[axum_macros::debug_handler]
pub(crate) async fn get(
    State(state): State<AppState>,
    TypedHeader(Authorization(bearer)): TypedHeader<Authorization<Bearer>>,
) -> Response<axum::body::Body> {
    let bearer = bearer.token();
    if bearer.len() != 32 {
        return invalid_token();
    }

    let Ok(bearer_uuid) = bearer
        .parse::<uuid::fmt::Simple>()
        .map(uuid::fmt::Simple::into_uuid)
    else {
        return invalid_token();
    };

    let Ok(mut db) = state.db_pool.get().await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    let Ok(stored) = AccessToken::get(&mut db, bearer_uuid).await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let Some(mut access_token_stored) = stored else {
        return invalid_token();
    };

    if access_token_stored.exp < time::UtcDateTime::now() {
        // this is probably a very short span of time
        // but kill the key anyway
        let _ = AccessToken::delete(&mut db, bearer_uuid).await;
        return invalid_token();
    }
    drop(db);

    access_token_stored.groups =
        crate::endpoints::oidc::get_client_groups(&access_token_stored.client_id);

    #[derive(Debug, Serialize)]
    struct UserinfoResponse<'o> {
        sub: crate::model::UserId,
        #[serde(skip_serializing_if = "Option::is_none")]
        email: Option<&'o str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        email_verified: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<&'o str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        given_name: Option<&'o str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        family_name: Option<&'o str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        picture: Option<&'o str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        locale: Option<&'o str>,
        groups: &'o [&'static str],
    }

    let mut scope_profile = false;
    let mut scope_email = false;
    for scope in access_token_stored.scope.split(' ') {
        if scope == "profile" {
            scope_profile = true;
        }
        if scope == "email" {
            scope_email = true;
        }
    }

    let mut response = axum::Json(&UserinfoResponse {
        sub: access_token_stored.user_id,
        email: scope_email.then_some(access_token_stored.email.as_str()),
        email_verified: scope_email.then_some(access_token_stored.email_verified),
        name: scope_profile.then_some(access_token_stored.name.as_str()),
        given_name: scope_profile
            .then_some(access_token_stored.given_name.as_deref())
            .flatten(),
        family_name: scope_profile
            .then_some(access_token_stored.family_name.as_deref())
            .flatten(),
        picture: scope_profile
            .then_some(access_token_stored.picture.as_deref())
            .flatten(),
        locale: scope_profile
            .then_some(access_token_stored.locale.as_deref())
            .flatten(),
        groups: access_token_stored.groups,
    })
    .into_response();

    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        const { HeaderValue::from_static("no-store") },
    );
    response
}
