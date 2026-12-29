create table google_grant
(
    user_id       varchar primary key not null,
    -- null if goog rejects a token
    refresh_token varchar             null,
    scope         varchar             not null
);

-- yeah just assume the scopes are the same on all tokens lmao
insert into google_grant (user_id, refresh_token, scope)
select distinct on (user_id) user_id,
                             google_refresh_token,
                             coalesce((select string_agg(distinct one_scope, ' ' order by one_scope)
                                       from unnest(string_to_array(old_set.scopes, ' ')) as one_scope
                                       where one_scope <> ''), '')
from (select user_id,
             google_refresh_token,
             min(expires)                    as first_expires,
             string_agg(distinct scope, ' ') as scopes
      from refresh_token
      where google_refresh_token is not null
      group by user_id, google_refresh_token) as old_set
order by user_id, first_expires desc, google_refresh_token;

alter table refresh_token
    add column google_grant_id varchar null references google_grant (user_id);

update refresh_token
set google_grant_id = user_id
where google_refresh_token is not null;

alter table refresh_token
    drop column google_refresh_token;
