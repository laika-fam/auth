#[expect(unnameable_types, reason = "leave diesel codegen alone")]
pub mod schema;

use crate::model::AccountProvenance;
use crate::model::UserId;
use anyhow::Context as _;
use diesel::ExpressionMethods as _;
use diesel::dsl::case_when;
use diesel::sql_types::Nullable;
use diesel::sql_types::Varchar;
use diesel::upsert::excluded;
use diesel_async::AsyncPgConnection;
use diesel_async::RunQueryDsl as _;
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

pub(crate) async fn find_or_create_user(
    db: &mut AsyncPgConnection,
    provenance: AccountProvenance,
    email: &str,
    given_name: &str,
    family_name: Option<&str>,
) -> anyhow::Result<UserId> {
    let base = diesel::insert_into(schema::user_::table)
        .values((
            schema::user_::email.eq(email),
            schema::user_::given_name.eq(given_name),
            schema::user_::family_name.eq(family_name),
            schema::user_::local_known.eq(true),
        ))
        .on_conflict(schema::user_::email)
        .do_update();

    let id = match provenance {
        AccountProvenance::Google => {
            base.set((
                // google only fills in what is missing, cannot overwrite present data
                schema::user_::family_name.eq(coalesce(
                    schema::user_::family_name,
                    excluded(schema::user_::family_name),
                )),
                schema::user_::google_known.eq(true),
            ))
            .returning(schema::user_::id)
            .get_result(db)
            .await
        }
        AccountProvenance::Local => {
            let first_registration = schema::user_::local_known.eq(false);

            base.set((
                // this overrides anything
                schema::user_::given_name.eq(case_when(
                    first_registration,
                    excluded(schema::user_::given_name),
                )
                .otherwise(schema::user_::given_name)),
                schema::user_::family_name.eq(case_when(
                    first_registration,
                    excluded(schema::user_::family_name),
                )
                .otherwise(schema::user_::family_name)),
                schema::user_::local_known.eq(true),
            ))
            .returning(schema::user_::id)
            .get_result(db)
            .await
        }
    };

    id.map(UserId).context("find or create user account")
}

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
