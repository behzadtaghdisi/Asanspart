#!/usr/bin/env bash
# Exports users from a Remnawave panel for Asanspart's migration page.
#
# Run as root on the Remnawave server:
#   bash remnawave-export.sh                 # writes remnawave-export.json
#   bash remnawave-export.sh /root/rw.json   # another file name
#
# It only reads. It finds Remnawave's database in the "remnawave-db" Docker
# container; change that with DB_CONTAINER=…, DB_USER=… and DB_NAME=…, or
# point it at any database with DATABASE_URL=postgres://… (needs psql).
# The file holds every user's subscription token and passwords: keep it safe
# and delete it after the migration.
set -euo pipefail

OUT="${1:-remnawave-export.json}"
DB_CONTAINER="${DB_CONTAINER:-remnawave-db}"
APP_CONTAINER="${APP_CONTAINER:-remnawave}"
DB_USER="${DB_USER:-postgres}"
DB_NAME="${DB_NAME:-postgres}"

q() {
	if [ -n "${DATABASE_URL:-}" ]; then
		psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -AtX "$@"
	else
		docker exec -i "$DB_CONTAINER" psql -U "$DB_USER" -d "$DB_NAME" -v ON_ERROR_STOP=1 -AtX "$@"
	fi
}

has_table() { [ "$(q -c "SELECT to_regclass('public.$1') IS NOT NULL")" = "t" ]; }
rows() { echo "(SELECT coalesce(json_agg(to_jsonb(t)), '[]'::json) FROM $1 t)"; }

if ! has_table users; then
	echo "No Remnawave users table found. Set DB_CONTAINER or DATABASE_URL." >&2
	exit 1
fi

SUB="${SUB_PUBLIC_DOMAIN:-}"
if [ -z "$SUB" ] && [ -z "${DATABASE_URL:-}" ]; then
	SUB="$(docker exec "$APP_CONTAINER" printenv SUB_PUBLIC_DOMAIN 2>/dev/null || true)"
fi
if [ -z "$SUB" ] && [ -f /opt/remnawave/.env ]; then
	SUB="$(grep -E '^SUB_PUBLIC_DOMAIN=' /opt/remnawave/.env | tail -1 | cut -d= -f2- | tr -d '"'"'" || true)"
fi

TRAFFIC="'[]'::json"; has_table user_traffic && TRAFFIC="$(rows user_traffic)"
SQUADS="'[]'::json"; has_table internal_squads && SQUADS="(SELECT coalesce(json_agg(json_build_object('uuid', uuid, 'name', name)), '[]'::json) FROM internal_squads)"
MEMBERS="'[]'::json"; has_table internal_squad_members && MEMBERS="$(rows internal_squad_members)"
DEVICES="'[]'::json"; has_table hwid_user_devices && DEVICES="$(rows hwid_user_devices)"

q -v sub="$SUB" > "$OUT" <<SQL
SELECT json_build_object(
	'source', 'remnawave',
	'subPublicDomain', :'sub',
	'users', $(rows users),
	'traffic', $TRAFFIC,
	'squads', $SQUADS,
	'members', $MEMBERS,
	'devices', $DEVICES);
SQL
chmod 600 "$OUT"
N="$(q -c 'SELECT count(*) FROM users')"
echo "Wrote $OUT: $N users. Subscription domain: ${SUB:-unknown}"
echo "Upload it on Asanspart: Backup & migration -> From Remnawave."
