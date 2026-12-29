pub mod schema;

use crate::model::UserId;
use anyhow::Context as _;
use diesel::ExpressionMethods as _;
use diesel_async::AsyncPgConnection;
use diesel_async::RunQueryDsl as _;

pub(crate) async fn find_or_create_user(
    db: &mut AsyncPgConnection,
    email: &str,
) -> anyhow::Result<UserId> {
    diesel::insert_into(schema::user_::table)
        .values(schema::user_::email.eq(email))
        .on_conflict(schema::user_::email)
        .do_update()
        .set(schema::user_::email.eq(email))
        .returning(schema::user_::id)
        .get_result(db)
        .await
        .map(UserId)
        .context("find or create user account")
}
