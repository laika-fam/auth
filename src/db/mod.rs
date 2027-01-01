mod ephemeral;

#[expect(unnameable_types, reason = "leave diesel codegen alone")]
pub mod schema;

pub(crate) use ephemeral::delete_access_token;
pub(crate) use ephemeral::delete_session;
pub(crate) use ephemeral::get_access_token;
pub(crate) use ephemeral::get_backing_oauth_state;
pub(crate) use ephemeral::get_session;
pub(crate) use ephemeral::get_standalone_goog_state;
pub(crate) use ephemeral::insert_access_token;
pub(crate) use ephemeral::insert_auth_code;
pub(crate) use ephemeral::insert_backing_oauth_state;
pub(crate) use ephemeral::insert_last_proof_time;
pub(crate) use ephemeral::insert_session;
pub(crate) use ephemeral::insert_standalone_goog_state;
pub(crate) use ephemeral::take_auth_code;
pub(crate) use ephemeral::take_backing_oauth_state;
pub(crate) use ephemeral::take_standalone_goog_state;

use diesel::sql_types::Nullable;
use diesel::sql_types::Varchar;
use serde::Serialize;

diesel::define_sql_function! {
    fn coalesce(x: Nullable<Varchar>, y: Nullable<Varchar>) -> Nullable<Varchar>;
}

/// From the given Diesel column ZSTs, generate a changeset tuple acceptable to `.do_update().set(...)`.
#[macro_export]
macro_rules! set_excluded {
    ($( $col:path, ) +) => {
        {
            use diesel::ExpressionMethods as _;
            (
                $(
                    $col.eq(diesel::upsert::excluded($col)),
                )*
            )
        }
    };
}

/// Insert or update a `user_` row and return only the columns in `$returning`.
macro_rules! find_or_create_user {
    (
        $db:expr,
        $provenance:expr,
        $email:expr,
        $given_name:expr,
        $family_name:expr,
        $returning:expr $(,)?
    ) => {{
        async {
            use anyhow::Context as _;
            use diesel::ExpressionMethods as _;
            use diesel::dsl::case_when;
            use diesel::upsert::excluded;
            use diesel_async::RunQueryDsl as _;

            let db = $db;
            let provenance = $provenance;
            let email = $email;
            let given_name = $given_name;
            let family_name = $family_name;
            let returning = $returning;

            let base = diesel::insert_into($crate::db::schema::user_::table)
                .values((
                    $crate::db::schema::user_::email.eq(email),
                    $crate::db::schema::user_::given_name.eq(given_name),
                    $crate::db::schema::user_::family_name.eq(family_name),
                    $crate::db::schema::user_::local_known.eq(true),
                ))
                .on_conflict($crate::db::schema::user_::email)
                .do_update();

            let row = match provenance {
                $crate::model::AccountProvenance::Google => {
                    base.set((
                        // google only fills in what is missing, cannot overwrite present data
                        $crate::db::schema::user_::family_name.eq($crate::db::coalesce(
                            $crate::db::schema::user_::family_name,
                            excluded($crate::db::schema::user_::family_name),
                        )),
                        $crate::db::schema::user_::google_known.eq(true),
                    ))
                    .returning(returning)
                    .get_result(db)
                    .await
                }
                $crate::model::AccountProvenance::Local => {
                    let first_registration = $crate::db::schema::user_::local_known.eq(false);

                    base.set((
                        // this overrides anything
                        $crate::db::schema::user_::given_name.eq(case_when(
                            first_registration,
                            excluded($crate::db::schema::user_::given_name),
                        )
                        .otherwise($crate::db::schema::user_::given_name)),
                        $crate::db::schema::user_::family_name.eq(case_when(
                            first_registration,
                            excluded($crate::db::schema::user_::family_name),
                        )
                        .otherwise($crate::db::schema::user_::family_name)),
                        $crate::db::schema::user_::local_known.eq(true),
                    ))
                    .returning(returning)
                    .get_result(db)
                    .await
                }
            };

            row.context("find or create user account")
        }
    }};
}

pub(crate) use find_or_create_user;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, diesel_derive_enum::DbEnum)]
#[serde(rename_all = "kebab-case")]
#[db_enum(existing_type_path = "crate::db::schema::sql_types::PendingEmailKind")]
#[db_enum(value_style = "kebab-case")]
pub(crate) enum PendingEmailKind {
    Register,
    SignInStandalone,
    SignInOauth,
    Manage,
}
