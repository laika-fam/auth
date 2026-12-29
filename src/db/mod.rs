pub mod schema;

use anyhow::Context as _;
use diesel::ExpressionMethods as _;
use diesel_async::AsyncPgConnection;
use diesel_async::RunQueryDsl as _;

// every sign-in method resolves the same exact email to the same account
// call only after the email has been proven and access has been granted
pub(crate) async fn find_or_create_user_account(
    db: &mut AsyncPgConnection,
    email: &str,
) -> anyhow::Result<uuid::Uuid> {
    // a no-op update makes concurrent callers wait and returns the winner's id
    diesel::insert_into(schema::user_account::table)
        .values(schema::user_account::email.eq(email))
        .on_conflict(schema::user_account::email)
        .do_update()
        .set(schema::user_account::email.eq(email))
        .returning(schema::user_account::id)
        .get_result(db)
        .await
        .context("find or create user account")
}
