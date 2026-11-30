-- An account's own brand: the name and logo its panel and its users'
-- subscription pages show. Accounts below inherit it.
ALTER TABLE admins ADD COLUMN brand_name text NOT NULL DEFAULT '';
ALTER TABLE admins ADD COLUMN brand_logo text NOT NULL DEFAULT '';
