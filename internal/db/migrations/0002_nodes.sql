-- Config profiles, inbounds, nodes, hosts, group access and usage history.

-- A profile is a full Xray server config. Its inbounds are kept as rows so
-- groups, hosts and nodes can point at them.
CREATE TABLE config_profiles (
    id         bigserial PRIMARY KEY,
    name       text NOT NULL,
    config     jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX config_profiles_name_key ON config_profiles (lower(name));

CREATE TABLE inbounds (
    id         bigserial PRIMARY KEY,
    profile_id bigint NOT NULL REFERENCES config_profiles (id) ON DELETE CASCADE,
    tag        text NOT NULL,
    protocol   text NOT NULL,
    port       int NOT NULL,
    network    text NOT NULL,
    security   text NOT NULL,
    flow       text NOT NULL DEFAULT '',
    ss_method  text NOT NULL DEFAULT '',
    raw        jsonb NOT NULL,
    UNIQUE (profile_id, tag)
);

CREATE TABLE nodes (
    id                 bigserial PRIMARY KEY,
    name               text NOT NULL,
    address            text NOT NULL,
    api_port           int NOT NULL,
    cert_sha256        text NOT NULL,
    secret             text NOT NULL,
    country            text NOT NULL DEFAULT '',
    traffic_multiplier double precision NOT NULL DEFAULT 1,
    enabled            boolean NOT NULL DEFAULT true,
    profile_id         bigint REFERENCES config_profiles (id) ON DELETE SET NULL,
    note               text NOT NULL DEFAULT '',
    sort_order         int NOT NULL DEFAULT 0,
    connected          boolean NOT NULL DEFAULT false,
    last_seen_at       timestamptz,
    last_error         text NOT NULL DEFAULT '',
    xray_version       text NOT NULL DEFAULT '',
    node_version       text NOT NULL DEFAULT '',
    state_hash         text NOT NULL DEFAULT '',
    traffic_batch      bigint NOT NULL DEFAULT 0,
    traffic_up_bytes   bigint NOT NULL DEFAULT 0,
    traffic_down_bytes bigint NOT NULL DEFAULT 0,
    online_users       int NOT NULL DEFAULT 0,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT nodes_multiplier_check CHECK (traffic_multiplier >= 0 AND traffic_multiplier <= 100)
);
CREATE UNIQUE INDEX nodes_name_key ON nodes (lower(name));

-- The inbounds of its profile that a node runs.
CREATE TABLE node_inbounds (
    node_id    bigint NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    inbound_id bigint NOT NULL REFERENCES inbounds (id) ON DELETE CASCADE,
    PRIMARY KEY (node_id, inbound_id)
);

-- The inbounds a group gives its users (unless the group has all_inbounds).
CREATE TABLE group_inbounds (
    group_id   bigint NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    inbound_id bigint NOT NULL REFERENCES inbounds (id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, inbound_id)
);

-- A host is an address users connect to for an inbound, such as a domain,
-- a CDN or a relay, with optional overrides of the inbound's settings.
CREATE TABLE hosts (
    id             bigserial PRIMARY KEY,
    inbound_id     bigint NOT NULL REFERENCES inbounds (id) ON DELETE CASCADE,
    remark         text NOT NULL,
    address        text NOT NULL,
    port           int NOT NULL DEFAULT 0,
    sni            text NOT NULL DEFAULT '',
    host_header    text NOT NULL DEFAULT '',
    path           text NOT NULL DEFAULT '',
    alpn           text NOT NULL DEFAULT '',
    fingerprint    text NOT NULL DEFAULT '',
    allow_insecure boolean NOT NULL DEFAULT false,
    enabled        boolean NOT NULL DEFAULT true,
    sort_order     int NOT NULL DEFAULT 0,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX hosts_inbound_idx ON hosts (inbound_id);

-- Hourly traffic of each user on each node, after the node's multiplier.
CREATE TABLE user_usage (
    user_id    bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    node_id    bigint NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    hour       timestamptz NOT NULL,
    up_bytes   bigint NOT NULL DEFAULT 0,
    down_bytes bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, node_id, hour)
);
CREATE INDEX user_usage_hour_idx ON user_usage (hour);

-- Hourly real traffic of each node.
CREATE TABLE node_usage (
    node_id    bigint NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    hour       timestamptz NOT NULL,
    up_bytes   bigint NOT NULL DEFAULT 0,
    down_bytes bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (node_id, hour)
);
