alter table refresh_token add column google_refresh_token varchar null;

-- rows whose grant was cleared would otherwise refresh without google
delete from refresh_token
using google_grant
where refresh_token.google_grant_id = google_grant.user_id
    and google_grant.refresh_token is null;

update refresh_token
set google_refresh_token = google_grant.refresh_token
from google_grant
where refresh_token.google_grant_id = google_grant.user_id;

alter table refresh_token drop column google_grant_id;

drop table google_grant;
