-- Certificates can also be issued with DNS-01 through ArvanCloud's DNS
-- (dns-arvan), where .ir domains usually live: Cloudflare does not take them.
ALTER TABLE certificates DROP CONSTRAINT IF EXISTS certificates_method_check;
ALTER TABLE certificates ADD CONSTRAINT certificates_method_check
    CHECK (method IN ('http', 'dns-cloudflare', 'dns-arvan', 'upload', 'self-signed'));
