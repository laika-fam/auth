delete
from refresh_token;

delete
from google_grant;

alter table refresh_token
    drop constraint refresh_token_google_grant_id_fkey,
    drop constraint refresh_token_user_id_fkey,
    alter column user_id type varchar using user_id::varchar,
    alter column google_grant_id type varchar using google_grant_id::varchar;

alter table google_grant
    drop constraint google_grant_user_id_fkey,
    alter column user_id type varchar using user_id::varchar;

alter table refresh_token
    add foreign key (google_grant_id) references google_grant (user_id);

drop table user_account;
