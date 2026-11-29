-- TLS certificates the panel issues (ACME), was given, or made itself. They
-- serve the panel, the subscription address and TLS inbounds on nodes.
CREATE TABLE certificates (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL,
    domains     text[] NOT NULL,
    -- http: ACME HTTP-01 on port 80 of the panel (node_id NULL) or a node;
    -- dns-cloudflare: ACME DNS-01 through Cloudflare; upload; self-signed.
    method      text NOT NULL CHECK (method IN ('http', 'dns-cloudflare', 'upload', 'self-signed')),
    node_id     bigint REFERENCES nodes(id) ON DELETE SET NULL,
    dns_token   text,
    email       text NOT NULL DEFAULT '',
    cert_pem    text,
    key_pem     text,
    not_after   timestamptz,
    issuer      text NOT NULL DEFAULT '',
    auto_renew  boolean NOT NULL DEFAULT true,
    status      text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'issuing', 'valid', 'failed')),
    last_error  text NOT NULL DEFAULT '',
    log         text NOT NULL DEFAULT '',
    issued_at   timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
