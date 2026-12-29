-- one google grant per google account, shared by that account's refresh tokens.
-- refresh_token is null once google rejects it; the row stays so existing
-- refresh tokens remain tied to google and recover on the next consent.
create table google_grant (
    user_id varchar primary key not null,
    refresh_token varchar null,
    scope varchar not null
);

-- keep each account's newest google token, estimated by the earliest expiry
-- among the rows that carry it. the recorded scopes are only a guess until
-- the next sign-in asks google for the scopes actually granted.
insert into google_grant (user_id, refresh_token, scope)
select distinct on (user_id)
    user_id,
    google_refresh_token,
    coalesce((
        select string_agg(distinct one_scope, ' ' order by one_scope)
        from unnest(string_to_array(legacy.scopes, ' ')) as one_scope
        where one_scope <> ''
    ), '')
from (
    select
        user_id,
        google_refresh_token,
        min(expires) as first_expires,
        string_agg(distinct scope, ' ') as scopes
    from refresh_token
    where google_refresh_token is not null
    group by user_id, google_refresh_token
) as legacy
order by user_id, first_expires desc, google_refresh_token;

alter table refresh_token
    add column google_grant_id varchar null references google_grant (user_id);

update refresh_token
set google_grant_id = user_id
where google_refresh_token is not null;

alter table refresh_token drop column google_refresh_token;
