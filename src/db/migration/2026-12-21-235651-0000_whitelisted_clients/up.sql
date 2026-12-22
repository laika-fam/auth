create table group_whitelist (
    id uuid primary key default gen_random_uuid(),
    group_ varchar not null,
    email varchar not null
);

create index group_whitelist_group_ on group_whitelist (group_);
create unique index group_whitelist_group__email on group_whitelist (group_, email);
