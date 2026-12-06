-- Builds a SQL script that puts this panel's users into a Remnawave database,
-- for going back to Remnawave. It only reads here. The script it returns
-- keeps what users' apps hold (subscription token, VLESS UUID, Trojan and
-- Shadowsocks passwords), so links keep working once the subscription domain
-- points at Remnawave again. Users are matched by name: existing ones are
-- updated, others created. Groups become internal squads of the same name
-- ("default" is Remnawave's "Default-Squad"); give new squads their inbounds
-- in Remnawave afterwards. Remnawave keeps times in UTC without a zone.
WITH u AS (
	SELECT u.*,
		CASE
			WHEN NOT u.enabled THEN 'DISABLED'
			WHEN u.status = 'limited' THEN 'LIMITED'
			WHEN u.status = 'expired' THEN 'EXPIRED'
			ELSE 'ACTIVE'
		END AS rw_status,
		CASE u.reset_strategy
			WHEN 'day' THEN 'DAY' WHEN 'week' THEN 'WEEK' WHEN 'month' THEN 'MONTH'
			WHEN 'month_rolling' THEN 'MONTH_ROLLING' ELSE 'NO_RESET'
		END AS rw_strategy,
		-- Remnawave needs an end date: users without one get 2099, users
		-- waiting for their first connection get their days from now.
		coalesce(u.expire_at,
			CASE WHEN u.hold_days > 0 THEN now() + make_interval(days => u.hold_days) END,
			'2099-12-31 00:00:00+00'::timestamptz) AS rw_expire,
		nullif(left(regexp_replace(upper(coalesce(u.tags[1], '')), '[^A-Z0-9_]', '_', 'g'), 16), '') AS rw_tag
	FROM users u
),
squads AS (
	SELECT DISTINCT CASE WHEN lower(g.name) = 'default' THEN 'Default-Squad' ELSE g.name END AS name
	FROM groups g JOIN user_groups ug ON ug.group_id = g.id
),
lines AS (
	SELECT 0 AS part, '' AS name, format('INSERT INTO internal_squads (name) VALUES (%L) ON CONFLICT (name) DO NOTHING;', s.name) AS line
	FROM squads s
	UNION ALL
	SELECT 1, u.username, format(
		'INSERT INTO users (short_uuid, username, status, traffic_limit_bytes, traffic_limit_strategy, expire_at, '
		'last_traffic_reset_at, sub_revoked_at, trojan_password, vless_uuid, ss_password, description, tag, telegram_id, '
		'email, hwid_device_limit, created_at, updated_at) VALUES (%L, %L, %L, %s, %L, %L, %L, %L, %L, %L, %L, %L, %L, %s, %L, %s, %L, now()) '
		'ON CONFLICT (username) DO UPDATE SET short_uuid = EXCLUDED.short_uuid, status = EXCLUDED.status, '
		'traffic_limit_bytes = EXCLUDED.traffic_limit_bytes, traffic_limit_strategy = EXCLUDED.traffic_limit_strategy, '
		'expire_at = EXCLUDED.expire_at, last_traffic_reset_at = EXCLUDED.last_traffic_reset_at, '
		'sub_revoked_at = EXCLUDED.sub_revoked_at, trojan_password = EXCLUDED.trojan_password, '
		'vless_uuid = EXCLUDED.vless_uuid, ss_password = EXCLUDED.ss_password, description = EXCLUDED.description, '
		'tag = EXCLUDED.tag, telegram_id = EXCLUDED.telegram_id, email = EXCLUDED.email, '
		'hwid_device_limit = EXCLUDED.hwid_device_limit, updated_at = now();',
		u.sub_token, u.username, u.rw_status, u.traffic_limit_bytes, u.rw_strategy,
		(u.rw_expire AT TIME ZONE 'UTC')::text,
		(u.last_reset_at AT TIME ZONE 'UTC')::text,
		(u.sub_revoked_at AT TIME ZONE 'UTC')::text,
		u.trojan_password, u.vless_uuid::text, u.ss_password, nullif(u.note, ''), u.rw_tag,
		coalesce(u.telegram_id::text, 'NULL'), nullif(u.email, ''), coalesce(nullif(u.device_limit, 0)::text, 'NULL'),
		(u.created_at AT TIME ZONE 'UTC')::text)
	FROM u
	UNION ALL
	SELECT 2, u.username, format(
		'INSERT INTO user_traffic (id, used_traffic_bytes, lifetime_used_traffic_bytes, online_at, first_connected_at) '
		'SELECT id, %s, %s, %L, %L FROM users WHERE username = %L ON CONFLICT (id) DO UPDATE SET '
		'used_traffic_bytes = EXCLUDED.used_traffic_bytes, lifetime_used_traffic_bytes = EXCLUDED.lifetime_used_traffic_bytes, '
		'online_at = EXCLUDED.online_at, first_connected_at = EXCLUDED.first_connected_at;',
		u.traffic_used_bytes, greatest(u.lifetime_used_bytes, u.traffic_used_bytes),
		(u.last_online_at AT TIME ZONE 'UTC')::text, (u.first_used_at AT TIME ZONE 'UTC')::text, u.username)
	FROM u
	UNION ALL
	SELECT 3, u.username, format(
		'INSERT INTO internal_squad_members (internal_squad_uuid, user_id) SELECT s.uuid, x.id FROM internal_squads s, users x '
		'WHERE s.name = %L AND x.username = %L ON CONFLICT DO NOTHING;',
		CASE WHEN lower(g.name) = 'default' THEN 'Default-Squad' ELSE g.name END, u.username)
	FROM u JOIN user_groups ug ON ug.user_id = u.id JOIN groups g ON g.id = ug.group_id
	UNION ALL
	SELECT 4, u.username, format(
		'INSERT INTO hwid_user_devices (hwid, user_id, platform, os_version, device_model, user_agent, request_ip, created_at, updated_at) '
		'SELECT %L, id, %L, %L, %L, %L, %L, %L, %L FROM users WHERE username = %L ON CONFLICT DO NOTHING;',
		left(d.hwid, 64), nullif(d.platform, ''), nullif(d.os_version, ''), nullif(d.model, ''), nullif(d.user_agent, ''),
		nullif(d.ip, ''), (d.first_seen AT TIME ZONE 'UTC')::text, (d.last_seen AT TIME ZONE 'UTC')::text, u.username)
	FROM u JOIN user_devices d ON d.user_id = u.id
)
SELECT concat_ws(E'\n',
	'-- Asanspart users for Remnawave, made ' || to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI') || ' UTC: '
		|| (SELECT count(*) FROM users) || ' users.',
	'-- Run on the Remnawave server:',
	'--   docker exec -i remnawave-db psql -U postgres -d postgres -v ON_ERROR_STOP=1 < this-file.sql',
	'-- then restart Remnawave: cd /opt/remnawave && docker compose restart',
	'BEGIN;',
	(SELECT string_agg(line, E'\n' ORDER BY part, name, line) FROM lines),
	'COMMIT;') AS script;
