-- Email lives on user_. Sessions, auth codes, access tokens, and refresh
-- tokens keep user_id and load email from that row. Existing copies are
-- discarded; breaking current table data is acceptable.
alter table session
    drop column email;

alter table auth_code
    drop column email;

alter table access_token
    drop column email;

alter table refresh_token
    drop column email;
