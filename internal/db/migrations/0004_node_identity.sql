-- The certificate and key the panel made for a node created in the panel
-- first, sealed with the panel's secret key, so the install command can be
-- shown again.
ALTER TABLE nodes ADD COLUMN identity text;
-- Whether the node's Xray is stopped because it was switched off.
ALTER TABLE nodes ADD COLUMN stopped boolean NOT NULL DEFAULT false;
