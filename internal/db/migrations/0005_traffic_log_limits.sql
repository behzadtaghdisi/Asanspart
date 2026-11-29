-- The traffic log of a node is named by an epoch; batch numbers count within
-- it. A reinstalled node starts a new log.
ALTER TABLE nodes ADD COLUMN traffic_epoch text NOT NULL DEFAULT '';
-- Connections nodes refused because the user was already connected from as
-- many addresses as allowed.
ALTER TABLE users ADD COLUMN ip_limit_hits bigint NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN ip_limit_hit_at timestamptz;
-- The state of each node's Psiphon tunnels, as it last reported.
ALTER TABLE nodes ADD COLUMN psiphon jsonb;
