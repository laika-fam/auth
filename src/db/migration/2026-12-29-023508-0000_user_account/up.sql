create table user_account
(
    -- exposed to clients as u_<uuid>
    id    uuid primary key not null default gen_random_uuid(),
    email varchar          not null unique
);

-- old google_ ids have no account to point at
delete
from refresh_token;

delete
from google_grant;

alter table refresh_token
    drop constraint refresh_token_google_grant_id_fkey;

alter table google_grant
    alter column user_id type uuid using user_id::uuid,
    add foreign key (user_id) references user_account (id) on delete cascade;

alter table refresh_token
    alter column user_id type uuid using user_id::uuid,
    alter column google_grant_id type uuid using google_grant_id::uuid,
    add foreign key (user_id) references user_account (id) on delete cascade,
    add foreign key (google_grant_id) references google_grant (user_id);
