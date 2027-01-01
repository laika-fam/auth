-- nothing is live yet; recreate so the new column sits after kind
drop table pending_email;

create table pending_email
(
    id                       uuid primary key                  default gen_random_uuid(),
    email                    varchar(90)              not null,
    browser_id               uuid                     not null,
    kind                     pending_email_kind       not null,
    backing_oauth_state_id   uuid                     null,
    given_name               varchar                  not null,
    family_name              varchar                  null,
    otp_hash                 bytea                    not null,
    link_token               uuid unique              not null default gen_random_uuid(),
    attempt_no               bigint                   not null default 0,
    successfully_consumed    boolean                  not null default false,
    expires                  timestamp with time zone not null
);
