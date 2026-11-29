-- Devices that fetched a user's subscription, by the hardware id apps such
-- as Happ and v2RayTun send (x-hwid). A user's device limit counts them.
CREATE TABLE user_devices (
    id          bigserial PRIMARY KEY,
    user_id     bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    hwid        text NOT NULL,
    platform    text NOT NULL DEFAULT '',
    os_version  text NOT NULL DEFAULT '',
    model       text NOT NULL DEFAULT '',
    user_agent  text NOT NULL DEFAULT '',
    ip          text NOT NULL DEFAULT '',
    first_seen  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, hwid)
);
