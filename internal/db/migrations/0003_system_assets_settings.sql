-- The server snapshot each node reports (CPU, memory, disk, load, network).
ALTER TABLE nodes ADD COLUMN system jsonb;

-- Files the nodes need next to Xray, such as geoip.dat and geosite.dat.
-- They are uploaded in the panel and pushed to every node.
CREATE TABLE assets (
    name        text PRIMARY KEY,
    content     bytea NOT NULL,
    sha256      text NOT NULL,
    size_bytes  bigint NOT NULL,
    updated_at  timestamptz NOT NULL DEFAULT now()
);
