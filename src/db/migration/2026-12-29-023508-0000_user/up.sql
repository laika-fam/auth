create table user_
(
    id           uuid primary key not null default gen_random_uuid(),
    email        varchar          not null unique,
    given_name   varchar          not null,
    -- google has this optional
    family_name  varchar          null,
    google_known bool             not null default false,
    local_known  bool             not null default false
);

-- lol
delete
from refresh_token;
delete
from google_grant;

alter table refresh_token
    drop constraint refresh_token_google_grant_id_fkey;

alter table google_grant
    alter column user_id type uuid using user_id::uuid,
    add foreign key (user_id) references user_ (id) on delete cascade;

alter table refresh_token
    alter column user_id type uuid using user_id::uuid,
    alter column google_grant_id type uuid using google_grant_id::uuid,
    add foreign key (user_id) references user_ (id) on delete cascade,
    add foreign key (google_grant_id) references google_grant (user_id);
