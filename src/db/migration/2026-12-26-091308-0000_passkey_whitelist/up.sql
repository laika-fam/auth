create table passkey_whitelist (
    id uuid primary key default gen_random_uuid(),
    email varchar(90) unique not null,
    verified boolean not null default false,
    cloudflare_id uuid unique not null
);