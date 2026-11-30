-- The state of a node's optional VPN cores (OpenVPN installed or not, which
-- WireGuard and OpenVPN inbounds run).
ALTER TABLE nodes ADD COLUMN cores jsonb;
