pub mod schema;

use crate::model::UserId;
use anyhow::Context as _;
use diesel::ExpressionMethods as _;
use diesel::sql_types::Nullable;
use diesel::sql_types::Varchar;
use diesel_async::AsyncPgConnection;
use diesel_async::RunQueryDsl as _;

diesel::define_sql_function! {
    fn coalesce(x: Nullable<Varchar>, y: Nullable<Varchar>) -> Nullable<Varchar>;
}

// stored names win; only a missing family name is filled in
pub(crate) async fn find_or_create_user(
    db: &mut AsyncPgConnection,
    email: &str,
    given_name: &str,
    family_name: Option<&str>,
) -> anyhow::Result<UserId> {
    diesel::insert_into(schema::user_::table)
        .values((
            schema::user_::email.eq(email),
            schema::user_::given_name.eq(given_name),
            schema::user_::family_name.eq(family_name),
        ))
        .on_conflict(schema::user_::email)
        .do_update()
        .set(schema::user_::family_name.eq(coalesce(schema::user_::family_name, family_name)))
        .returning(schema::user_::id)
        .get_result(db)
        .await
        .map(UserId)
        .context("find or create user account")
}
