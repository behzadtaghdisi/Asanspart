-- Hosts can turn TLS on or off for the link users get (a plain inbound behind
-- a CDN that serves TLS, for example). '' keeps the inbound's own security.
ALTER TABLE hosts ADD COLUMN security text NOT NULL DEFAULT '';

-- A next plan set by hand on the user (traffic and days), for when no ready
-- plan fits. next_plan_id and next_plan are never both set.
ALTER TABLE users ADD COLUMN next_plan jsonb;
