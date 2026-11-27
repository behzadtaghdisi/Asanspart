-- Accounts, roles, sessions, users, plans, groups, ledger and audit log.

CREATE TABLE settings (
    key        text PRIMARY KEY,
    value      jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE roles (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL,
    builtin     boolean NOT NULL DEFAULT false,
    permissions jsonb NOT NULL DEFAULT '{}',
    limits      jsonb NOT NULL DEFAULT '{}',
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX roles_name_key ON roles (lower(name));

-- Panel accounts: owners, admins, resellers and sub-resellers. path is the
-- chain of ancestor ids ("/1/5/9/") used for subtree queries.
CREATE TABLE admins (
    id              bigserial PRIMARY KEY,
    username        text NOT NULL,
    password_hash   text NOT NULL,
    is_owner        boolean NOT NULL DEFAULT false,
    role_id         bigint REFERENCES roles (id),
    parent_id       bigint REFERENCES admins (id),
    path            text NOT NULL DEFAULT '',
    enabled         boolean NOT NULL DEFAULT true,
    expire_at       timestamptz,
    pool_bytes      bigint,
    pool_used_bytes bigint NOT NULL DEFAULT 0,
    limits          jsonb NOT NULL DEFAULT '{}',
    totp_secret     text NOT NULL DEFAULT '',
    totp_enabled    boolean NOT NULL DEFAULT false,
    totp_last_step  bigint NOT NULL DEFAULT 0,
    note            text NOT NULL DEFAULT '',
    last_login_at   timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT admins_role_check CHECK ((is_owner AND role_id IS NULL) OR (NOT is_owner AND role_id IS NOT NULL)),
    CONSTRAINT admins_pool_check CHECK (pool_bytes IS NULL OR pool_bytes >= 0)
);
CREATE UNIQUE INDEX admins_username_key ON admins (lower(username));
CREATE INDEX admins_path_idx ON admins (path text_pattern_ops);
CREATE INDEX admins_parent_idx ON admins (parent_id);

CREATE TABLE admin_recovery_codes (
    admin_id  bigint NOT NULL REFERENCES admins (id) ON DELETE CASCADE,
    code_hash bytea NOT NULL,
    used_at   timestamptz,
    PRIMARY KEY (admin_id, code_hash)
);

CREATE TABLE sessions (
    id           bigserial PRIMARY KEY,
    admin_id     bigint NOT NULL REFERENCES admins (id) ON DELETE CASCADE,
    token_hash   bytea NOT NULL,
    mfa_pending  boolean NOT NULL DEFAULT false,
    ip           text NOT NULL DEFAULT '',
    user_agent   text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL
);
CREATE UNIQUE INDEX sessions_token_key ON sessions (token_hash);
CREATE INDEX sessions_admin_idx ON sessions (admin_id);

CREATE TABLE api_tokens (
    id           bigserial PRIMARY KEY,
    admin_id     bigint NOT NULL REFERENCES admins (id) ON DELETE CASCADE,
    name         text NOT NULL,
    token_hash   bytea NOT NULL,
    prefix       text NOT NULL,
    scopes       jsonb NOT NULL DEFAULT 'null',
    allowed_ips  text[] NOT NULL DEFAULT '{}',
    expires_at   timestamptz,
    last_used_at timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX api_tokens_hash_key ON api_tokens (token_hash);

-- Failed sign-ins, keyed by "ip:<address>" or "user:<name>", for lockouts.
CREATE TABLE login_failures (
    id  bigserial PRIMARY KEY,
    key text NOT NULL,
    at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX login_failures_key_at_idx ON login_failures (key, at);

-- Groups decide which inbounds their users get.
CREATE TABLE groups (
    id           bigserial PRIMARY KEY,
    name         text NOT NULL,
    note         text NOT NULL DEFAULT '',
    all_inbounds boolean NOT NULL DEFAULT false,
    enabled      boolean NOT NULL DEFAULT true,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX groups_name_key ON groups (lower(name));
INSERT INTO groups (name, note, all_inbounds) VALUES ('default', 'All inbounds, including ones added later', true);

-- Plans (templates) are ready-made user settings.
CREATE TABLE plans (
    id                  bigserial PRIMARY KEY,
    name                text NOT NULL,
    traffic_limit_bytes bigint NOT NULL DEFAULT 0,
    duration_days       int NOT NULL DEFAULT 0,
    start_on_first_use  boolean NOT NULL DEFAULT false,
    device_limit        int NOT NULL DEFAULT 0,
    ip_limit            int NOT NULL DEFAULT 0,
    speed_down_mbps     int NOT NULL DEFAULT 0,
    speed_up_mbps       int NOT NULL DEFAULT 0,
    reset_strategy      text NOT NULL DEFAULT 'never',
    reset_interval_days int NOT NULL DEFAULT 0,
    group_ids           bigint[] NOT NULL DEFAULT '{}',
    sort_order          int NOT NULL DEFAULT 0,
    available           boolean NOT NULL DEFAULT true,
    note                text NOT NULL DEFAULT '',
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX plans_name_key ON plans (lower(name));

-- Users are the people or devices that connect. sub_token is the secret in
-- the subscription link; vless_uuid, trojan_password and ss_password are the
-- proxy credentials. Imported users keep the values they had elsewhere.
CREATE TABLE users (
    id                  bigserial PRIMARY KEY,
    username            text NOT NULL,
    owner_id            bigint NOT NULL REFERENCES admins (id),
    enabled             boolean NOT NULL DEFAULT true,
    status              text NOT NULL DEFAULT 'active',
    sub_token           text NOT NULL,
    vless_uuid          uuid NOT NULL,
    trojan_password     text NOT NULL,
    ss_password         text NOT NULL,
    traffic_limit_bytes bigint NOT NULL DEFAULT 0,
    traffic_used_bytes  bigint NOT NULL DEFAULT 0,
    lifetime_used_bytes bigint NOT NULL DEFAULT 0,
    reset_strategy      text NOT NULL DEFAULT 'never',
    reset_interval_days int NOT NULL DEFAULT 0,
    last_reset_at       timestamptz,
    expire_at           timestamptz,
    hold_days           int NOT NULL DEFAULT 0,
    first_used_at       timestamptz,
    device_limit        int NOT NULL DEFAULT 0,
    ip_limit            int NOT NULL DEFAULT 0,
    speed_down_mbps     int NOT NULL DEFAULT 0,
    speed_up_mbps       int NOT NULL DEFAULT 0,
    plan_id             bigint REFERENCES plans (id) ON DELETE SET NULL,
    next_plan_id        bigint REFERENCES plans (id) ON DELETE SET NULL,
    allocated_bytes     bigint NOT NULL DEFAULT 0,
    reset_count         int NOT NULL DEFAULT 0,
    note                text NOT NULL DEFAULT '',
    tags                text[] NOT NULL DEFAULT '{}',
    telegram_id         bigint,
    email               text NOT NULL DEFAULT '',
    sub_revoked_at      timestamptz,
    last_online_at      timestamptz,
    created_by          bigint REFERENCES admins (id) ON DELETE SET NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_username_key ON users (lower(username));
CREATE UNIQUE INDEX users_sub_token_key ON users (sub_token);
CREATE UNIQUE INDEX users_vless_uuid_key ON users (vless_uuid);
CREATE INDEX users_owner_idx ON users (owner_id);
CREATE INDEX users_status_idx ON users (status);
CREATE INDEX users_expire_idx ON users (expire_at);

CREATE TABLE user_groups (
    user_id  bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    group_id bigint NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, group_id)
);
CREATE INDEX user_groups_group_idx ON user_groups (group_id);

-- Every change to a reseller's traffic pool, and every user it creates.
CREATE TABLE admin_ledger (
    id       bigserial PRIMARY KEY,
    admin_id bigint NOT NULL REFERENCES admins (id) ON DELETE CASCADE,
    at       timestamptz NOT NULL DEFAULT now(),
    kind     text NOT NULL,
    bytes    bigint NOT NULL DEFAULT 0,
    user_id  bigint,
    username text NOT NULL DEFAULT '',
    actor_id bigint,
    note     text NOT NULL DEFAULT ''
);
CREATE INDEX admin_ledger_admin_at_idx ON admin_ledger (admin_id, at DESC);
CREATE INDEX admin_ledger_kind_at_idx ON admin_ledger (admin_id, kind, at);

CREATE TABLE audit_log (
    id          bigserial PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    admin_id    bigint REFERENCES admins (id) ON DELETE SET NULL,
    admin_name  text NOT NULL DEFAULT '',
    action      text NOT NULL,
    target_type text NOT NULL DEFAULT '',
    target_id   text NOT NULL DEFAULT '',
    target_name text NOT NULL DEFAULT '',
    details     jsonb NOT NULL DEFAULT '{}',
    ip          text NOT NULL DEFAULT '',
    via         text NOT NULL DEFAULT ''
);
CREATE INDEX audit_log_at_idx ON audit_log (at DESC);
CREATE INDEX audit_log_admin_idx ON audit_log (admin_id, at DESC);
