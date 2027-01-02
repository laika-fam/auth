alter table session
    drop column email;

alter table auth_code
    drop column email;

alter table access_token
    drop column email;

alter table refresh_token
    drop column email;
