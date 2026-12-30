#[expect(unnameable_types, reason = "leave diesel codegen alone")]
pub mod schema;

use crate::model::UserId;
use anyhow::Context as _;
use diesel::ExpressionMethods as _;
use diesel::dsl::case_when;
use diesel::sql_types::Nullable;
use diesel::sql_types::Varchar;
use diesel::upsert::excluded;
use diesel_async::AsyncPgConnection;
use diesel_async::RunQueryDsl as _;

diesel::define_sql_function! {
    fn coalesce(x: Nullable<Varchar>, y: Nullable<Varchar>) -> Nullable<Varchar>;
}

/// How the account being found or created was reached.
#[derive(Copy, Clone, Debug)]
pub(crate) enum AccountProof {
    /// Google vouched for the email, so its names only fill in what is missing.
    Google,
    /// The mailbox was proven by registration, so its names replace any stored name
    /// until a registration has completed once.
    // registration confirmation, which will construct this, is not implemented yet
    #[expect(dead_code)]
    Registration,
}

pub(crate) async fn find_or_create_user(
    db: &mut AsyncPgConnection,
    email: &str,
    given_name: &str,
    family_name: Option<&str>,
    proof: AccountProof,
) -> anyhow::Result<UserId> {
    let insert = diesel::insert_into(schema::user_::table);
    let id = match proof {
        AccountProof::Google => {
            insert
                .values((
                    schema::user_::email.eq(email),
                    schema::user_::given_name.eq(given_name),
                    schema::user_::family_name.eq(family_name),
                    schema::user_::google_known.eq(true),
                ))
                .on_conflict(schema::user_::email)
                .do_update()
                .set((
                    // the stored name takes precedence; google only fills in what is missing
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
        AccountProof::Registration => {
            // a completed registration owns the name; later ones leave it alone
            let first_registration = schema::user_::local_known.eq(false);
            insert
                .values((
                    schema::user_::email.eq(email),
                    schema::user_::given_name.eq(given_name),
                    schema::user_::family_name.eq(family_name),
                    schema::user_::local_known.eq(true),
                ))
                .on_conflict(schema::user_::email)
                .do_update()
                .set((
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

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, diesel_derive_enum::DbEnum)]
#[db_enum(existing_type_path = "crate::db::schema::sql_types::PendingEmailKind")]
#[db_enum(value_style = "kebab-case")]
pub(crate) enum PendingEmailKind {
    Register,
    SignIn,
    Manage,
}
