create table session
(
    id                   uuid primary key                  not null,
    user_id              uuid                              not null,
    browser_id           uuid                              not null,
    email                varchar                           not null,
    email_verified       boolean                           not null,
    name                 varchar                           not null,
    given_name           varchar                           null,
    family_name          varchar                           null,
    picture              varchar                           null,
    locale               varchar                           null,
    scope                varchar                           not null,
    google_access_token  varchar                           null,
    has_google_grant     boolean                           not null,
    google_token_expiry  timestamp with time zone          null,
    expires              timestamp with time zone          not null
);

create table backing_oauth_state
(
    id             uuid primary key           not null,
    client_id      varchar                    not null,
    redirect_uri   varchar                    not null,
    state          varchar                    null,
    nonce          varchar                    null,
    code_challenge varchar                    not null,
    scope          varchar                    not null,
    browser_id     uuid                       not null,
    reconsent_for  varchar                    null,
    expires        timestamp with time zone   not null
);

create table auth_code
(
    id                   uuid primary key           not null,
    user_id              uuid                       not null,
    browser_id           uuid                       not null,
    email                varchar                    not null,
    email_verified       boolean                    not null,
    name                 varchar                    not null,
    given_name           varchar                    null,
    family_name          varchar                    null,
    picture              varchar                    null,
    locale               varchar                    null,
    scope                varchar                    not null,
    google_access_token  varchar                    null,
    has_google_grant     boolean                    not null,
    google_token_expiry  timestamp with time zone   null,
    client_id            varchar                    not null,
    redirect_uri         varchar                    not null,
    nonce                varchar                    null,
    code_challenge       varchar                    not null,
    expires              timestamp with time zone   not null
);

create table access_token
(
    id              uuid primary key           not null,
    user_id         uuid                       not null,
    email           varchar                    not null,
    email_verified  boolean                    not null,
    name            varchar                    not null,
    given_name      varchar                    null,
    family_name     varchar                    null,
    picture         varchar                    null,
    locale          varchar                    null,
    client_id       varchar                    not null,
    scope           varchar                    not null,
    exp             timestamp with time zone   not null
);

create table standalone_goog_state
(
    id             uuid primary key           not null,
    reconsent_for  varchar                    null,
    expires        timestamp with time zone   not null
);

create table last_proof_time
(
    user_id     uuid                       not null,
    browser_id  uuid                       not null,
    proved_at   timestamp with time zone   not null,
    expires     timestamp with time zone   not null,
    primary key (user_id, browser_id)
);
