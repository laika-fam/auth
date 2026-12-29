pub mod schema;

use crate::model::UserId;
use anyhow::Context as _;
use diesel::ExpressionMethods as _;
use diesel_async::AsyncPgConnection;
use diesel_async::RunQueryDsl as _;

// every sign-in method resolves the same exact email to the same account
// call only after the email has been proven and access has been granted
pub(crate) async fn find_or_create_user(
    db: &mut AsyncPgConnection,
    email: &str,
) -> anyhow::Result<UserId> {
    // a no-op update makes concurrent callers wait and returns the winner's id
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
