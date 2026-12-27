#![expect(
    clippy::unused_async,
    reason = "axum handlers must be async so they implement Handler"
)]

use crate::AppState;
use axum::extract::State;
use axum::http::HeaderValue;
use axum::response::IntoResponse as _;

#[axum_macros::debug_handler]
pub(crate) async fn get(State(state): State<AppState>) -> axum::http::Response<axum::body::Body> {
    let issuer = &state.issuer;

    let mut r = axum::Json(serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{}/oidc/authorize", issuer),
        "token_endpoint": format!("{}/oidc/token", issuer),
        "userinfo_endpoint": format!("{}/oidc/userinfo", issuer),
        "jwks_uri": format!("{}/oidc/jwks.json", issuer),
        "scopes_supported": [
            "openid",
            "profile",
            "email",
        ],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_basic"],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": [
            "sub",
            "iss",
            "aud",
            "exp",
            "iat",
            "nonce",
            "at_hash",
            "name",
            "given_name",
            "family_name",
            "picture",
            "locale",
            "email",
            "email_verified",
            "groups",
        ],
    }))
    .into_response();

    r.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        const { HeaderValue::from_static("no-store") },
    );
    r
}
