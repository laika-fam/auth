create table passkey_whitelist
(
    email         varchar(90) primary key not null,
    verified      boolean                 not null default false,
    cloudflare_id uuid unique                      default null
);