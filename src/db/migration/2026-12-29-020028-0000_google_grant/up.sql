create table google_grant
(
    user_id       varchar primary key not null,
    -- null if goog rejects a token
    refresh_token varchar             null,
    scope         varchar             not null
);

alter table refresh_token
    add column google_grant_id varchar null references google_grant (user_id);

update refresh_token
set google_grant_id = user_id
where google_refresh_token is not null;

alter table refresh_token
    drop column google_refresh_token;
