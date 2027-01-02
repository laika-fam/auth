alter table session
    add column email varchar;

update session
set email = user_.email
from user_
where user_.id = session.user_id;

alter table session
    alter column email set not null;

alter table auth_code
    add column email varchar;

update auth_code
set email = user_.email
from user_
where user_.id = auth_code.user_id;

alter table auth_code
    alter column email set not null;

alter table access_token
    add column email varchar;

update access_token
set email = user_.email
from user_
where user_.id = access_token.user_id;

alter table access_token
    alter column email set not null;

alter table refresh_token
    add column email varchar;

update refresh_token
set email = user_.email
from user_
where user_.id = refresh_token.user_id;

alter table refresh_token
    alter column email set not null;
