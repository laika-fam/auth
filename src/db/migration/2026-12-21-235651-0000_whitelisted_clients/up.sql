create table client_whitelist (
    id uuid primary key default gen_random_uuid(),
    client_id varchar not null,
    email varchar not null
);

create index client_whitelist_client_id on client_whitelist (client_id);
create unique index client_whitelist_client_id_email on client_whitelist (client_id, email);
