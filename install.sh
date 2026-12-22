#!/usr/bin/env bash
# Asanspart installer: panel or node, on Debian or Ubuntu.
#
#   bash <(curl -fsSL https://raw.githubusercontent.com/behzadtaghdisi/Asanspart/main/install.sh)
#
# Run with --help for the options. Everything it asks can also be given as an
# option, so it works unattended with --yes.
set -Eeuo pipefail

REPO="behzadtaghdisi/Asanspart"
BIN="/usr/local/bin/asanspart"
CONF_DIR="/etc/asanspart"
PANEL_CONF="$CONF_DIR/panel.json"
PANEL_DATA="/var/lib/asanspart"
NODE_DATA="/var/lib/asanspart-node"
UNIT_DIR="/etc/systemd/system"
SERVICE_USER="asanspart"
LIB_DIR="/usr/local/lib/asanspart"
MENU_BIN="/usr/local/bin/asp"
UPDATE_DIR="/var/lib/asanspart-update"

# --- output ------------------------------------------------------------------
if [[ -t 1 ]]; then
  B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; D=$'\e[2m'; N=$'\e[0m'
else
  B=""; G=""; Y=""; R=""; D=""; N=""
fi
say()  { printf '%s\n' "$*"; }
step() { printf '%s==>%s %s\n' "$B" "$N" "$*"; }
ok()   { printf '%s✓%s %s\n' "$G" "$N" "$*"; }
warn() { printf '%s!%s %s\n' "$Y" "$N" "$*" >&2; }
die()  { printf '%sخطا / error:%s %s\n' "$R" "$N" "$*" >&2; exit 1; }
trap 'die "the installer stopped at line $LINENO (command: $BASH_COMMAND)"' ERR

# Temporary folders are removed when the script ends, however it ends. An
# update the panel asked for records its failure for the panel to show.
CLEANUP=()
on_exit() {
  local rc=$?
  trap - ERR
  if ((${#CLEANUP[@]})); then rm -rf "${CLEANUP[@]}"; fi
  if [[ ${FROM_REQUEST:-0} -eq 1 && $rc -ne 0 ]]; then update_result failed; fi
  exit "$rc"
}
trap on_exit EXIT

usage() {
  cat <<'EOF'
Asanspart installer

Usage: install.sh [command] [options]

Commands (with no command, a menu asks; after installing, "asp" opens it):
  panel                 install the panel
  node                  install a node on this server
  update [panel|node]   install the newest version and restart (default: both)
  uninstall panel|node|all
                        remove a service (its data stays unless --purge)
  status                show what is installed and running
  password [NAME]       set a new password for a panel account (default: the
                        owner); --disable-2fa also turns off two-step sign-in
  restart [panel|node]  restart the services
  logs [panel|node]     follow the service log
  backup [FILE]         write a full panel backup
  restore FILE          replace the panel with a backup (asks first)

Options for everything:
  --version TAG      install this release, such as v0.2.0 (default: the latest)
  --binary FILE      use this file instead of downloading (for servers that
                     cannot reach GitHub)
  --url URL          download the program from this address instead
  --no-service       do not create or start systemd services
  -y, --yes          do not ask; use the options and defaults
  -h, --help         this help

Panel options:
  --domain NAME      domain pointing at this server; gets a free Let's Encrypt
                     certificate (ports 80 and the panel port must be open)
  --email ADDRESS    email for Let's Encrypt notices (optional)
  --port N           panel port (default: 443 with a domain, otherwise 2053)
  --ip-only          no domain: HTTPS with a self-signed certificate
  --http             no domain: plain HTTP (only for use behind your own proxy)
  --public-ip IP     this server's public address, when it cannot be detected
  --sub-port N       port that serves subscription links without HTTPS, used
                     with --ip-only (default: 8080)
  --db-url URL       use this PostgreSQL instead of installing one
  --owner NAME       name of the first account (default: admin)
  --owner-password P password of the first account (default: generated)

Node options:
  --setup KEY        the setup key from "New node" in the panel (asnode-setup1.…);
                     it holds everything, so nothing is asked
  --panel-ip IP      address of the panel; only it may control the node
  --api-port N       node API port (default: 62050)
  --no-geo           do not download geoip.dat and geosite.dat

Uninstall options:
  --purge            also delete the configuration and data
EOF
}

# --- arguments ---------------------------------------------------------------
CMD=""; TARGET=""; VERSION=""; BINARY=""; URL=""; NO_SERVICE=0; YES=0; FROM_REQUEST=0; NO_2FA=0
DOMAIN=""; EMAIL=""; PORT=""; MODE=""; SUB_PORT=""; DB_URL=""; OWNER=""; OWNER_PW=""
PANEL_IP=""; API_PORT=""; PURGE=0; PUBLIC_IP=""; NO_GEO=0; SETUP=""

while (($#)); do
  case "$1" in
    panel|node|all|both|update|uninstall|status|password|restart|logs|backup|restore|menu)
      if [[ -z "$CMD" ]]; then CMD="$1"; elif [[ -z "$TARGET" ]]; then TARGET="$1"; else die "unexpected: $1"; fi ;;
    --from-request) FROM_REQUEST=1; YES=1 ;;
    --disable-2fa) NO_2FA=1 ;;
    --no-geo) NO_GEO=1 ;;
    --setup) SETUP="${2:?}"; shift ;;
    --version) VERSION="${2:?}"; shift ;;
    --binary) BINARY="${2:?}"; shift ;;
    --url) URL="${2:?}"; shift ;;
    --no-service) NO_SERVICE=1 ;;
    -y|--yes) YES=1 ;;
    --domain) DOMAIN="${2:?}"; shift ;;
    --email) EMAIL="${2:?}"; shift ;;
    --port) PORT="${2:?}"; shift ;;
    --ip-only) MODE="selfsigned" ;;
    --http) MODE="http" ;;
    --public-ip) PUBLIC_IP="${2:?}"; shift ;;
    --sub-port) SUB_PORT="${2:?}"; shift ;;
    --db-url) DB_URL="${2:?}"; shift ;;
    --owner) OWNER="${2:?}"; shift ;;
    --owner-password) OWNER_PW="${2:?}"; shift ;;
    --panel-ip) PANEL_IP="${2:?}"; shift ;;
    --api-port) API_PORT="${2:?}"; shift ;;
    --purge) PURGE=1 ;;
    -h|--help) usage; exit 0 ;;
    -*) die "unknown option: $1 (try --help)" ;;
    *)
      if [[ "$CMD" =~ ^(password|backup|restore)$ && -z "$TARGET" ]]; then TARGET="$1"
      else die "unknown option: $1 (try --help)"; fi ;;
  esac
  shift
done

# --- helpers -----------------------------------------------------------------
[[ $EUID -eq 0 ]] || die "run this as root (use: sudo bash install.sh)"

TTY=""
if [[ $YES -eq 0 ]]; then
  if [[ -t 0 ]]; then TTY=/dev/stdin
  elif [[ -r /dev/tty ]] && { : </dev/tty; } 2>/dev/null; then TTY=/dev/tty; fi
fi

# ask PROMPT DEFAULT -> sets REPLY
ask() {
  local prompt="$1" def="${2:-}"
  REPLY="$def"
  [[ -n "$TTY" ]] || return 0
  local shown=""; [[ -n "$def" ]] && shown=" [$def]"
  printf '%s%s: ' "$prompt" "$shown" >&2
  local line=""; IFS= read -r line <"$TTY" || true
  [[ -n "$line" ]] && REPLY="$line"
  return 0
}

have() { command -v "$1" >/dev/null 2>&1; }
systemd_ok() { [[ $NO_SERVICE -eq 0 && -d /run/systemd/system ]]; }
rand() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "${1:-24}" || true; }
valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && (("$1" >= 1 && "$1" <= 65535)); }

# public_ip prints this server's IPv4 address. IPv4 comes first: a panel
# without IPv6 cannot reach a node by its IPv6 address, and the node only
# lets the panel's own addresses in. public_ip6 prints the IPv6 one, if any.
public_ip() {
  [[ -n "$PUBLIC_IP" ]] && { printf '%s' "$PUBLIC_IP"; return; }
  local ip=""
  for u in https://api.ipify.org https://ipv4.icanhazip.com https://ifconfig.me/ip https://ipinfo.io/ip; do
    ip="$(curl -4 -fsS -m 4 "$u" 2>/dev/null | tr -d '[:space:]' || true)"
    [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && { printf '%s' "$ip"; return; }
  done
  ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true)"
  if [[ -n "$ip" ]]; then printf '%s' "$ip"; return; fi
  # A server with IPv6 only.
  public_ip6
}

public_ip6() {
  local ip=""
  for u in https://api6.ipify.org https://ipv6.icanhazip.com; do
    ip="$(curl -6 -fsS -m 4 "$u" 2>/dev/null | tr -d '[:space:]' || true)"
    [[ "$ip" =~ ^[0-9a-fA-F:]+$ && "$ip" == *:* ]] && { printf '%s' "$ip"; return; }
  done
  ip -6 route get 2606:4700:4700::1111 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}' || true
}

fetch() { # fetch URL DEST
  if have curl; then curl -fsSL --retry 3 --connect-timeout 15 -o "$2" "$1"
  elif have wget; then wget -q -O "$2" "$1"
  else die "curl or wget is needed"; fi
}

apt_install() {
  have apt-get || die "this installer supports Debian and Ubuntu; install $* yourself and use --db-url"
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/dev/null
}

# --- the program -------------------------------------------------------------
install_binary() {
  local arch
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "unsupported processor: $(uname -m) (amd64 and arm64 are supported)" ;;
  esac
  [[ "$(uname -s)" == Linux ]] || die "only Linux is supported"

  local tmp; tmp="$(mktemp -d)"
  CLEANUP+=("$tmp")
  local file="$tmp/asanspart"

  if [[ -n "$BINARY" ]]; then
    [[ -f "$BINARY" ]] || die "file not found: $BINARY"
    cp "$BINARY" "$file"
    ok "using $BINARY"
  else
    local name="asanspart-linux-$arch" base
    if [[ -n "${ASANSPART_RELEASE_BASE:-}" ]]; then base="$ASANSPART_RELEASE_BASE"
    elif [[ -n "$VERSION" ]]; then base="https://github.com/$REPO/releases/download/$VERSION"
    else base="https://github.com/$REPO/releases/latest/download"; fi
    step "downloading ${VERSION:-the latest version} ($arch)"
    if [[ -n "$URL" ]]; then
      fetch "$URL" "$file" || die "download failed: $URL"
    else
      fetch "$base/$name" "$file" || die "download failed: $base/$name
  If this server cannot reach GitHub, download the file elsewhere, copy it here and use: --binary FILE"
      # The release publishes checksums; refuse a file that does not match.
      if fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" 2>/dev/null; then
        local want got
        want="$(awk -v n="$name" '$2==n || $2=="*"n {print $1; exit}' "$tmp/SHA256SUMS")"
        got="$(sha256sum "$file" | awk '{print $1}')"
        [[ -n "$want" && "$want" == "$got" ]] || die "the downloaded file does not match its checksum; not installing it"
        ok "checksum verified"
      else
        warn "no checksum file found; skipping the checksum check"
      fi
    fi
  fi
  chmod 0755 "$file"
  local ver; ver="$("$file" version 2>/dev/null || true)"
  [[ "$ver" == asanspart\ * ]] || die "the file is not the Asanspart program for this server ($(uname -m)); use asanspart-linux-$arch"
  install -m 0755 "$file" "$BIN.new"
  mv -f "$BIN.new" "$BIN"
  ok "installed $BIN ($("$BIN" version 2>/dev/null | head -1))"
  install_tools
}

# install_tools keeps a copy of this installer on the server, so "asp" opens
# the menu without downloading anything, and sets up the updater the panel
# uses: the panel (or a node) writes a request file and a root-owned systemd
# unit runs "update" from here. The panel itself never runs as root.
install_tools() {
  mkdir -p "$LIB_DIR"
  local self="${BASH_SOURCE[0]:-$0}"
  # The program carries the installer of its own version, so the copy kept
  # here is always the one that goes with it (and needs no download).
  if "$BIN" installer >"$LIB_DIR/install.sh.new" 2>/dev/null && head -1 "$LIB_DIR/install.sh.new" | grep -q '^#!/usr/bin/env bash'; then
    install -m 0755 "$LIB_DIR/install.sh.new" "$LIB_DIR/install.sh"
    rm -f "$LIB_DIR/install.sh.new"
  elif [[ -f "$self" && -r "$self" && "$self" != /dev/* && "$self" != /proc/* ]]; then
    rm -f "$LIB_DIR/install.sh.new"
    [[ "$(readlink -f "$self")" == "$LIB_DIR/install.sh" ]] || install -m 0755 "$self" "$LIB_DIR/install.sh"
  else
    if fetch "https://raw.githubusercontent.com/$REPO/main/install.sh" "$LIB_DIR/install.sh.new" 2>/dev/null; then
      install -m 0755 "$LIB_DIR/install.sh.new" "$LIB_DIR/install.sh"
    fi
    rm -f "$LIB_DIR/install.sh.new"
  fi
  if [[ ! -f "$LIB_DIR/install.sh" ]]; then
    warn "could not keep a copy of the installer; \"asp\" and updates from the panel are off"
    return 0
  fi
  printf '#!/usr/bin/env bash\nexec bash %s/install.sh "$@"\n' "$LIB_DIR" >"$MENU_BIN"
  chmod 0755 "$MENU_BIN"

  mkdir -p "$UPDATE_DIR"
  if id "$SERVICE_USER" >/dev/null 2>&1; then
    chown "root:$SERVICE_USER" "$UPDATE_DIR"; chmod 0770 "$UPDATE_DIR"
  else
    chmod 0700 "$UPDATE_DIR"
  fi
  systemd_ok || return 0
  printf '%s\n' "[Unit]" "Description=Asanspart update requested from the panel" "" \
    "[Service]" "Type=oneshot" "ExecStart=/bin/bash $LIB_DIR/install.sh update --from-request" \
    >"$UNIT_DIR/asanspart-update.service"
  printf '%s\n' "[Unit]" "Description=Watch for Asanspart update requests" "" \
    "[Path]" "PathChanged=$UPDATE_DIR/request" "Unit=asanspart-update.service" "" \
    "[Install]" "WantedBy=multi-user.target" \
    >"$UNIT_DIR/asanspart-update.path"
  systemctl daemon-reload
  systemctl enable --now asanspart-update.path >/dev/null 2>&1 || warn "could not start the update watcher"
}

# read_request takes what the panel asked for ("panel v0.3.0", "node", …)
# from the request file, accepting only known words.
read_request() {
  local f="$UPDATE_DIR/request" what="" ver=""
  [[ -f "$f" ]] || die "no update request"
  read -r what ver <"$f" || true
  rm -f "$f"
  [[ "$what" =~ ^(panel|node|both)$ ]] || die "bad update request: $what"
  if [[ "$ver" == file ]]; then
    # The panel (or, on a node, the panel through the node) left the
    # program here, for servers that cannot download it.
    [[ -s "$UPDATE_DIR/asanspart.new" ]] || die "the update file is missing"
    BINARY="$UPDATE_DIR/asanspart.new"
  elif [[ -n "$ver" && "$ver" != latest ]]; then
    [[ "$ver" =~ ^v[0-9]+(\.[0-9]+){1,2}(-[A-Za-z0-9.]+)?$ ]] || die "bad version: $ver"
    VERSION="$ver"
  fi
  TARGET="$what"
  return 0
}

# --- systemd -----------------------------------------------------------------
write_unit() { # write_unit NAME  (unit text on stdin)
  cat >"$UNIT_DIR/$1.service"
}

enable_service() {
  systemd_ok || { warn "systemd is not available here; start it yourself (see below)"; return 1; }
  systemctl daemon-reload
  systemctl enable "$1" >/dev/null 2>&1
  systemctl restart "$1"
}

wait_for() { # wait_for PORT SECONDS
  local i
  for ((i = 0; i < $2 * 5; i++)); do
    (echo >"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
    sleep 0.2
  done
  return 1
}

open_firewall() { # open_firewall PORT [from-IP]
  have ufw && ufw status 2>/dev/null | grep -q "Status: active" || return 0
  if [[ -n "${2:-}" ]]; then ufw allow from "$2" to any port "$1" proto tcp >/dev/null
  else ufw allow "$1/tcp" >/dev/null; fi
  ok "firewall (ufw): opened port $1"
}

# --- panel -------------------------------------------------------------------
setup_database() {
  [[ -n "$DB_URL" ]] && { ok "using the database you gave"; return; }
  step "setting up PostgreSQL"
  if ! have psql || ! { systemctl is-active --quiet postgresql 2>/dev/null || pg_isready -q 2>/dev/null; }; then
    apt_install postgresql
    systemd_ok && systemctl enable --now postgresql >/dev/null 2>&1 || true
  fi
  local pw; pw="$(rand 28)"
  local psql=(su postgres -c)
  if "${psql[@]}" "psql -tAc \"SELECT 1 FROM pg_roles WHERE rolname='asanspart'\"" | grep -q 1; then
    "${psql[@]}" "psql -qc \"ALTER ROLE asanspart WITH LOGIN PASSWORD '$pw'\""
  else
    "${psql[@]}" "psql -qc \"CREATE ROLE asanspart LOGIN PASSWORD '$pw'\""
  fi
  if ! "${psql[@]}" "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='asanspart'\"" | grep -q 1; then
    "${psql[@]}" "psql -qc \"CREATE DATABASE asanspart OWNER asanspart\""
  fi
  DB_URL="postgres://asanspart:$pw@127.0.0.1:5432/asanspart?sslmode=disable"
  ok "database ready"
}

install_panel() {
  local existing=0
  [[ -f "$PANEL_CONF" ]] && existing=1

  if [[ $existing -eq 0 ]]; then
    # --- questions
    if [[ -z "$DOMAIN" && -z "$MODE" ]]; then
      say ""
      say "${B}آدرس پنل / Panel address${N}"
      say "  دامنه‌ای که به این سرور وصل است را بنویس تا گواهی رایگان بگیرد."
      say "  Enter a domain that points at this server for a free certificate."
      ask "Domain (empty = use the IP address)" ""
      DOMAIN="$REPLY"
    fi
    if [[ -z "$DOMAIN" && -z "$MODE" ]]; then
      say ""
      say "  1) HTTPS با گواهی خودامضا / HTTPS, self-signed certificate (recommended)"
      say "     مرورگر یک‌بار هشدار می‌دهد؛ رمز شما رمزنگاری می‌شود."
      say "  2) HTTP ساده / plain HTTP (only behind your own reverse proxy)"
      ask "Choose" "1"
      [[ "$REPLY" == 2 ]] && MODE=http || MODE=selfsigned
    fi
    [[ -n "$DOMAIN" ]] && MODE="acme"
    [[ -n "$MODE" ]] || MODE=selfsigned
    if [[ "$MODE" == acme && -z "$EMAIL" ]]; then
      ask "Email for Let's Encrypt notices (optional)" ""
      EMAIL="$REPLY"
    fi
    if [[ -z "$PORT" ]]; then
      local def=2053; [[ "$MODE" == acme ]] && def=443
      ask "Panel port" "$def"
      PORT="$REPLY"
    fi
    if [[ "$MODE" == selfsigned && -z "$SUB_PORT" ]]; then
      ask "Port for subscription links (plain HTTP; apps cannot use a self-signed certificate)" "8080"
      SUB_PORT="$REPLY"
    fi
    if [[ -z "$OWNER" ]]; then
      ask "Name of the first account" "admin"
      OWNER="$REPLY"
    fi
    valid_port "$PORT" || die "invalid port: $PORT"
    [[ -z "$SUB_PORT" ]] || valid_port "$SUB_PORT" || die "invalid port: $SUB_PORT"
    [[ "$MODE" != selfsigned ]] || [[ "$SUB_PORT" != "$PORT" ]] || die "the subscription port must differ from the panel port"
  fi

  install_binary

  if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --home-dir "$PANEL_DATA" --shell /usr/sbin/nologin "$SERVICE_USER"
  fi
  mkdir -p "$PANEL_DATA" "$CONF_DIR"

  local ip=""
  if [[ $existing -eq 1 ]]; then
    step "the panel is already installed: updating the program only"
  else
    setup_database
    step "writing the configuration"
    # The configuration is written beside its place and moved there only when
    # everything worked, so a failed install can simply be run again.
    local newconf="$PANEL_CONF.new"
    rm -f "$newconf"
    local args=(panel init -config "$newconf" -database-url "$DB_URL" -listen ":$PORT" -data-dir "$PANEL_DATA")
    ip="$(public_ip)"
    [[ -n "$ip" ]] && args+=(-public-ip "$ip")
    case "$MODE" in
      acme) args+=(-acme-domain "$DOMAIN"); [[ -n "$EMAIL" ]] && args+=(-acme-email "$EMAIL") ;;
      selfsigned)
        [[ -n "$ip" ]] || die "could not find this server's IP address"
        args+=(-self-signed "$ip" -sub-listen ":$SUB_PORT" -sub-base-url "http://$ip:$SUB_PORT")
        ;;
      http) ;;
    esac
    "$BIN" "${args[@]}" >/dev/null

    step "creating the first account"
    local out
    if ! out="$("$BIN" admin create-owner -config "$newconf" -username "${OWNER:-admin}" ${OWNER_PW:+-password "$OWNER_PW"} 2>&1)"; then
      rm -f "$newconf"
      die "could not create the first account: $out"
    fi
    OWNER_PW="$(printf '%s\n' "$out" | awk -F': ' '/^Password:/ {print $2; exit}')"
    mv -f "$newconf" "$PANEL_CONF"
    chown -R "$SERVICE_USER:$SERVICE_USER" "$PANEL_DATA"
    chown "$SERVICE_USER:$SERVICE_USER" "$PANEL_CONF"
    chmod 0750 "$CONF_DIR"; chown "root:$SERVICE_USER" "$CONF_DIR"
    ok "account ready"
  fi

  local started=0
  if systemd_ok; then
    write_unit asanspart <<EOF
[Unit]
Description=Asanspart panel
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
User=$SERVICE_USER
Group=$SERVICE_USER
ExecStart=$BIN panel run -config $PANEL_CONF
Restart=always
RestartSec=3
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
    step "starting the panel"
    enable_service asanspart && started=1
  fi

  if [[ $existing -eq 1 ]]; then
    ok "updated"
    return
  fi

  local port_now="$PORT"
  if [[ $started -eq 1 ]]; then
    if wait_for "$port_now" 25; then ok "the panel is running"
    else
      journalctl -u asanspart -n 25 --no-pager 2>/dev/null || true
      die "the panel did not start; see the log above"
    fi
  fi
  open_firewall "$PORT"
  # Port 80 answers Let's Encrypt when the panel issues certificates (the
  # "Certificates" page); nothing listens there otherwise.
  open_firewall 80
  [[ "$MODE" == selfsigned ]] && open_firewall "$SUB_PORT"

  local url; url="$("$BIN" panel url -config "$PANEL_CONF" -host "${DOMAIN:-${ip:-SERVER-IP}}" 2>/dev/null || true)"
  say ""
  say "${B}${G}نصب تمام شد / Installed${N}"
  say "  ${B}Panel:${N}    ${url:-see $PANEL_CONF}"
  say "  ${B}Username:${N} ${OWNER:-admin}"
  say "  ${B}Password:${N} ${OWNER_PW:-"(the one you gave)"}"
  say ""
  say "  رمز را همین حالا جایی ذخیره کن؛ دوباره نمایش داده نمی‌شود."
  say "  Save the password now; it is not shown again."
  [[ "$MODE" == selfsigned ]] && say "  ${D}The browser warns about the certificate once; that is expected.${N}"
  [[ "$MODE" == http ]] && warn "plain HTTP sends the password unencrypted; put a TLS proxy in front"
  if [[ $started -eq 0 ]]; then
    say ""
    say "Start the panel yourself:  $BIN panel run -config $PANEL_CONF"
  fi
}

# --- node --------------------------------------------------------------------
# resolve_ip turns a name into its IPv4 address; an IP stays as it is.
resolve_ip() {
  local v="$1"
  if [[ "$v" =~ ^[0-9.]+$ || "$v" == *:* || "$v" == */* ]]; then printf '%s' "$v"; return; fi
  getent ahostsv4 "$v" 2>/dev/null | awk 'NR==1 {print $1}'
}

install_node() {
  local existing=0
  [[ -f "$UNIT_DIR/asanspart-node.service" || -f "$NODE_DATA/secret" ]] && existing=1
  # A setup key from the panel brings the identity, port and panel address,
  # and replaces whatever the node had.
  [[ -n "$SETUP" ]] && existing=0

  if [[ $existing -eq 0 && -z "$SETUP" ]]; then
    if [[ -z "$PANEL_IP" ]]; then
      say ""
      say "${B}آدرس پنل / Panel address${N}"
      say "  فقط این آدرس اجازه‌ی کنترل نود را دارد. خالی = همه (ناامن‌تر)."
      say "  Only this address may control the node. Empty = anyone with the key."
      ask "Panel server IP" ""
      PANEL_IP="$REPLY"
    fi
    [[ -n "$API_PORT" ]] || { ask "Node API port" "62050"; API_PORT="$REPLY"; }
    valid_port "$API_PORT" || die "invalid port: $API_PORT"
    if [[ -n "$PANEL_IP" ]]; then
      local resolved; resolved="$(resolve_ip "$PANEL_IP")"
      [[ -n "$resolved" ]] || die "could not find the address of $PANEL_IP; give the panel server's IP"
      [[ "$resolved" != "$PANEL_IP" ]] && warn "$PANEL_IP is a name; using its address $resolved (behind a CDN this is wrong: give the panel server's own IP)"
      PANEL_IP="$resolved"
    else
      warn "no panel IP given: the node answers anyone who has its key"
    fi
  fi

  install_binary

  if [[ $existing -eq 1 && -f "$UNIT_DIR/asanspart-node.service" ]]; then
    step "the node is already installed: updating the program only"
    systemd_ok && systemctl restart asanspart-node
    ok "updated"
    return
  fi

  mkdir -p "$NODE_DATA"
  chmod 0700 "$NODE_DATA"
  fetch_geo
  local key=""
  if [[ -n "$SETUP" ]]; then
    local out
    out="$("$BIN" node setup -data-dir "$NODE_DATA" "$SETUP")" || die "the setup key was not accepted"
    API_PORT="$(printf '%s\n' "$out" | awk -F= '$1=="port" {print $2}')"
    PANEL_IP="$(printf '%s\n' "$out" | awk -F= '$1=="panel_ips" {print $2}')"
    ok "node identity installed from the panel"
  else
    key="$("$BIN" node init -data-dir "$NODE_DATA" -port "$API_PORT" | awk 'NF {l=$0} END {print l}')"
    [[ "$key" == asnode1.* ]] || die "could not create the node key"
  fi

  local started=0
  if systemd_ok; then
    local ipflag=""; [[ -n "$PANEL_IP" ]] && ipflag=" -panel-ip $PANEL_IP"
    write_unit asanspart-node <<EOF
[Unit]
Description=Asanspart node
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$BIN node run -data-dir $NODE_DATA -listen :$API_PORT$ipflag
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
    step "starting the node"
    enable_service asanspart-node && started=1
    if [[ $started -eq 1 ]]; then
      wait_for "$API_PORT" 15 || { journalctl -u asanspart-node -n 25 --no-pager 2>/dev/null || true; die "the node did not start"; }
      ok "the node is running"
    fi
  fi
  local ip1
  for ip1 in ${PANEL_IP//,/ }; do open_firewall "$API_PORT" "$ip1"; done
  [[ -n "$PANEL_IP" ]] || open_firewall "$API_PORT"
  # The node answers Let's Encrypt on port 80 only while the panel issues a
  # certificate for this server's domain.
  open_firewall 80

  if [[ -n "$SETUP" ]]; then
    say ""
    say "${B}${G}نود نصب شد و به پنل وصل می‌شود / Node installed${N}"
    say "  پنل ظرف ۱۰ ثانیه وصل می‌شود؛ وضعیت را در صفحه‌ی نودها ببین."
    say "  The panel connects within 10 seconds; watch the Nodes page."
    say "  API port: $API_PORT   panel: ${PANEL_IP:-any}"
    if [[ $started -eq 0 ]]; then
      say ""
      say "Start the node yourself:  $BIN node run -data-dir $NODE_DATA -listen :$API_PORT${PANEL_IP:+ -panel-ip $PANEL_IP}"
    fi
    return
  fi

  say ""
  say "${B}${G}نود نصب شد / Node installed${N}"
  say "  ${B}Node key${N} (در پنل: نودها ← نود جدید / Panel: Nodes → New node):"
  say ""
  say "  $key"
  say ""
  local myip myip6
  myip="$(public_ip)"; myip6="$(public_ip6)"
  say "  آدرس این سرور را هم در پنل وارد کن / Use this server's address in the panel: ${B}$myip${N}"
  if [[ "$myip" == *:* ]]; then
    warn "this server has no IPv4 address: the panel server needs IPv6 to reach it"
  elif [[ -n "$myip6" ]]; then
    say "  (IPv6: $myip6 — فقط اگر سرور پنل هم IPv6 دارد / only if the panel server has IPv6 too)"
  fi
  say "  پورت‌های اینباندهایی که در پروفایل گذاشتی باید روی این سرور باز باشند."
  say "  The inbound ports you use in the profile must be open on this server."
  if [[ $started -eq 0 ]]; then
    say ""
    say "Start the node yourself:  $BIN node run -data-dir $NODE_DATA -listen :$API_PORT${PANEL_IP:+ -panel-ip $PANEL_IP}"
  fi
}

# fetch_geo puts geoip.dat and geosite.dat where the node's Xray reads them.
# The panel sends its own copies too (Profiles → Node files), which win.
fetch_geo() {
  [[ $NO_GEO -eq 0 ]] || return 0
  local dir="$NODE_DATA/assets" base="${ASANSPART_GEO_BASE:-https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download}"
  mkdir -p "$dir"
  local f
  for f in geoip.dat geosite.dat; do
    [[ -s "$dir/$f" ]] && continue
    if curl -fsSL --retry 2 --connect-timeout 10 -m 120 -o "$dir/$f.tmp" "$base/$f" 2>/dev/null; then
      mv -f "$dir/$f.tmp" "$dir/$f"; ok "downloaded $f"
    else
      rm -f "$dir/$f.tmp"
      warn "could not download $f; upload it in the panel (Profiles → Node files) if your rules use geoip or geosite"
    fi
  done
}

# --- update and uninstall ----------------------------------------------------
# update_result writes the outcome of an update the panel asked for, for the
# panel to show.
update_result() {
  printf '%s %s %s\n' "$1" "$(date -u +%FT%TZ)" "${2:-}" >"$UPDATE_DIR/last"
  if id "$SERVICE_USER" >/dev/null 2>&1; then chown "root:$SERVICE_USER" "$UPDATE_DIR/last" "$UPDATE_DIR/last.log" 2>/dev/null || true; fi
  chmod 0640 "$UPDATE_DIR/last" "$UPDATE_DIR/last.log" 2>/dev/null || true
}

do_update() {
  [[ -x "$BIN" ]] || die "nothing is installed (no $BIN)"
  if [[ $FROM_REQUEST -eq 1 ]]; then
    read_request
    exec > >(tee "$UPDATE_DIR/last.log") 2>&1
  fi
  case "${TARGET:-both}" in
    panel|node|both|all) ;;
    *) die "update what? panel or node" ;;
  esac
  install_binary
  # One program serves both, so every service on this server restarts.
  if systemd_ok; then
    for s in asanspart asanspart-node; do
      [[ -f "$UNIT_DIR/$s.service" ]] && { systemctl restart "$s"; ok "restarted $s"; }
    done
  fi
  if [[ "${TARGET:-both}" != panel && -d "$NODE_DATA" ]]; then fetch_geo; fi
  if [[ "$BINARY" == "$UPDATE_DIR/asanspart.new" ]]; then rm -f "$BINARY"; fi
  local v; v="$("$BIN" version 2>/dev/null | awk '{print $2}')"
  ok "updated to $v"
  if [[ $FROM_REQUEST -eq 1 ]]; then update_result ok "$v"; fi
  return 0
}

# --- everyday tools ----------------------------------------------------------
need_panel() { [[ -f "$PANEL_CONF" && -x "$BIN" ]] || die "the panel is not installed on this server"; }
# as_service runs the program as the panel's user, which owns its files.
as_service() {
  if id "$SERVICE_USER" >/dev/null 2>&1 && have runuser; then runuser -u "$SERVICE_USER" -- "$@"; else "$@"; fi
}

do_password() {
  need_panel
  local name="${TARGET:-}"
  if [[ -z "$name" ]]; then
    ask "Account name (نام حساب)" "${OWNER:-admin}"
    name="$REPLY"
  fi
  [[ -n "$name" ]] || die "give the account name"
  if [[ $NO_2FA -eq 0 && -n "$TTY" ]]; then
    ask "Also turn off two-step sign-in (2FA)? yes/no" "no"
    [[ "$REPLY" == yes || "$REPLY" == y ]] && NO_2FA=1
  fi
  local flags=(-config "$PANEL_CONF" -username "$name")
  [[ $NO_2FA -eq 1 ]] && flags+=(-disable-2fa)
  local out
  if ! out="$(as_service "$BIN" admin reset-password "${flags[@]}" 2>&1)"; then
    die "$out
  The owner is the account chosen at install (default: admin)."
  fi
  ok "$out"
  say "  $("$BIN" panel url -config "$PANEL_CONF" -host "$(public_ip)" 2>/dev/null || true)"
}

do_restart() {
  systemd_ok || die "no systemd here"
  local s done=0
  for s in asanspart asanspart-node; do
    [[ "${TARGET:-}" == panel && $s != asanspart ]] && continue
    [[ "${TARGET:-}" == node && $s != asanspart-node ]] && continue
    if [[ -f "$UNIT_DIR/$s.service" ]]; then systemctl restart "$s"; ok "restarted $s"; done=1; fi
  done
  [[ $done -eq 1 ]] || die "nothing to restart"
}

do_logs() {
  local s=asanspart
  if [[ "${TARGET:-}" == node || ! -f "$UNIT_DIR/asanspart.service" ]]; then s=asanspart-node; fi
  [[ -f "$UNIT_DIR/$s.service" ]] || die "nothing is installed"
  journalctl -u "$s" -n 100 -f --no-pager
}

do_backup() {
  need_panel
  local out="${TARGET:-/root/asanspart-backup-$(date +%F-%H%M).json.gz}"
  # The backup holds the panel's secret key: nobody else may read it here.
  local tmp; tmp="$(mktemp -d)"; chmod 0700 "$tmp"
  if id "$SERVICE_USER" >/dev/null 2>&1; then chown "$SERVICE_USER" "$tmp"; fi
  as_service "$BIN" panel backup -config "$PANEL_CONF" -out "$tmp/backup.json.gz"
  install -m 0600 "$tmp/backup.json.gz" "$out"
  rm -rf "$tmp"
  ok "backup written: $out"
}

do_restore() {
  need_panel
  local f="${TARGET:-}"
  if [[ -z "$f" ]]; then ask "Backup file" ""; f="$REPLY"; fi
  [[ -f "$f" ]] || die "file not found: $f"
  if [[ $YES -eq 0 ]]; then
    ask "Everything in this panel is replaced by $f. Type yes" "no"
    [[ "$REPLY" == yes ]] || die "cancelled"
  fi
  local tmp; tmp="$(mktemp -d)"; chmod 0700 "$tmp"
  install -m 0600 "$f" "$tmp/backup"
  if id "$SERVICE_USER" >/dev/null 2>&1; then chown -R "$SERVICE_USER" "$tmp"; fi
  if systemd_ok; then systemctl stop asanspart 2>/dev/null || true; fi
  if ! as_service "$BIN" panel restore -config "$PANEL_CONF" -in "$tmp/backup" -yes; then
    rm -rf "$tmp"
    if systemd_ok; then systemctl start asanspart || true; fi
    die "restore failed"
  fi
  rm -rf "$tmp"
  if systemd_ok; then systemctl start asanspart && ok "the panel is running with the backup"; fi
}

remove_service() { # remove_service NAME
  if [[ -f "$UNIT_DIR/$1.service" ]]; then
    systemd_ok && { systemctl disable --now "$1" >/dev/null 2>&1 || true; }
    rm -f "$UNIT_DIR/$1.service"
    ok "removed service $1"
  fi
}

# close_firewall takes back a port open_firewall opened (best effort).
close_firewall() { # close_firewall PORT
  have ufw && ufw status 2>/dev/null | grep -q "Status: active" || return 0
  local n
  # Rules "PORT/tcp" and "PORT/tcp from IP", numbered from the bottom up so
  # the numbers stay right while deleting.
  for n in $(ufw status numbered 2>/dev/null | awk -v p="$1/tcp" '$0 ~ "] "p" " {gsub(/[][]/,"",$1); print $1}' | sort -rn); do
    yes | ufw delete "$n" >/dev/null 2>&1 || true
  done
  return 0
}

# panel_port reads a port of the panel's configuration ("listen": ":2053").
panel_port() { # panel_port KEY
  [[ -f "$PANEL_CONF" ]] || return 0
  grep -o "\"$1\" *: *\"[^\"]*\"" "$PANEL_CONF" 2>/dev/null | grep -o '[0-9]*"$' | tr -d '"' || true
}

# drop_database deletes the panel's PostgreSQL database and role, when they
# are on this server.
drop_database() {
  have psql || return 0
  if ! su postgres -c "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='asanspart'\"" 2>/dev/null | grep -q 1; then
    return 0
  fi
  su postgres -c "psql -qc 'DROP DATABASE IF EXISTS asanspart WITH (FORCE)'" >/dev/null 2>&1 ||
    su postgres -c "psql -qc 'DROP DATABASE IF EXISTS asanspart'" >/dev/null 2>&1 ||
    { warn "could not delete the database 'asanspart'"; return 0; }
  su postgres -c "psql -qc 'DROP ROLE IF EXISTS asanspart'" >/dev/null 2>&1 || true
  ok "deleted the database 'asanspart'"
}

do_uninstall() {
  local what="${TARGET:-}"
  if [[ -z "$what" ]]; then
    [[ -n "$TTY" ]] || die "uninstall what? panel, node or all"
    say "  1) حذف پنل / Remove the panel"
    say "  2) حذف نود / Remove the node"
    say "  3) حذف هر دو / Remove both"
    ask "Choose" ""
    case "$REPLY" in 1) what=panel ;; 2) what=node ;; 3) what=all ;; *) die "cancelled" ;; esac
  fi
  [[ "$what" =~ ^(panel|node|all)$ ]] || die "uninstall what? panel, node or all"
  if [[ $YES -eq 0 && -n "$TTY" ]]; then
    if [[ $PURGE -eq 0 ]]; then
      say ""
      say "  داده‌ها هم پاک شوند؟ (دیتابیس، کاربرها، تنظیمات، کلید نود)"
      say "  Delete the data too? (database, users, settings, node key)"
      ask "yes = delete everything, no = keep the data for a later install" "no"
      [[ "$REPLY" == yes || "$REPLY" == y ]] && PURGE=1
    fi
    ask "Remove the $what$([[ $PURGE -eq 1 ]] && echo ' AND ALL ITS DATA') from this server? Type yes" "no"
    [[ "$REPLY" == yes ]] || die "cancelled"
  fi
  if [[ "$what" == panel || "$what" == all ]]; then
    local pport sport
    pport="$(panel_port listen)"; sport="$(panel_port subListen)"
    remove_service asanspart
    if [[ $PURGE -eq 1 ]]; then
      drop_database
      rm -rf "$CONF_DIR" "$PANEL_DATA"
      [[ -n "$pport" ]] && close_firewall "$pport"
      [[ -n "$sport" ]] && close_firewall "$sport"
      ok "deleted the panel configuration and data"
    else
      say "Panel configuration and data were kept ($CONF_DIR, $PANEL_DATA and the database). Use --purge to delete them."
    fi
  fi
  if [[ "$what" == node || "$what" == all ]]; then
    local nport=""
    nport="$(grep -o -- '-listen :[0-9]*' "$UNIT_DIR/asanspart-node.service" 2>/dev/null | grep -o '[0-9]*$' || true)"
    # Stopping the node also stops its OpenVPN and sing-box and takes back
    # its firewall and routing rules.
    remove_service asanspart-node
    if [[ $PURGE -eq 1 ]]; then
      # OpenVPN that the panel installed on this node goes too.
      if [[ -f "$NODE_DATA/openvpn/.installed-by-asanspart" ]] && have apt-get; then
        DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq openvpn >/dev/null 2>&1 && ok "removed OpenVPN"
      fi
      rm -rf "$NODE_DATA"
      [[ -n "$nport" ]] && close_firewall "$nport"
      ok "deleted the node data"
    else
      say "Node data was kept ($NODE_DATA). With --purge it is deleted, and a new install then gets a new key."
    fi
  fi
  # What is left when nothing on this server uses Asanspart any more.
  if [[ ! -f "$UNIT_DIR/asanspart.service" && ! -f "$UNIT_DIR/asanspart-node.service" ]]; then
    if systemd_ok; then systemctl disable --now asanspart-update.path >/dev/null 2>&1 || true; fi
    rm -f "$UNIT_DIR/asanspart-update.path" "$UNIT_DIR/asanspart-update.service" "$MENU_BIN"
    rm -rf "$LIB_DIR" "$UPDATE_DIR"
    if [[ ! -f "$PANEL_CONF" && ! -d "$NODE_DATA" ]]; then
      rm -f "$BIN"
      rmdir "$CONF_DIR" 2>/dev/null || true
      if id "$SERVICE_USER" >/dev/null 2>&1; then userdel "$SERVICE_USER" >/dev/null 2>&1 || true; fi
      ok "removed the program, the \"asp\" menu and the updater"
    else
      ok "removed the \"asp\" menu and the updater (the data is kept)"
    fi
  fi
  if systemd_ok; then systemctl daemon-reload; fi
  return 0
}

do_status() {
  if [[ -x "$BIN" ]]; then ok "program: $("$BIN" version 2>/dev/null | head -1)"; else warn "program: not installed"; fi
  local s label port
  for s in asanspart asanspart-node; do
    label=panel; [[ $s == asanspart-node ]] && label=node
    if [[ -f "$UNIT_DIR/$s.service" ]]; then
      if systemd_ok && systemctl is-active --quiet "$s"; then ok "$label: running"; else warn "$label: installed, not running (journalctl -u $s)"; fi
    else
      say "  $label: not installed"
    fi
  done
  if [[ -f "$PANEL_CONF" && -x "$BIN" ]]; then
    say "  panel address: $("$BIN" panel url -config "$PANEL_CONF" -host "$(public_ip)" 2>/dev/null || true)"
  fi
  if [[ -f "$NODE_DATA/secret" && -x "$BIN" ]]; then
    port="$(grep -o -- '-listen :[0-9]*' "$UNIT_DIR/asanspart-node.service" 2>/dev/null | grep -o '[0-9]*$' || true)"
    say "  node key: $("$BIN" node key -data-dir "$NODE_DATA" -listen ":${port:-62050}" 2>/dev/null || true)"
  fi
  return 0
}

# --- main --------------------------------------------------------------------
if [[ -z "$CMD" ]]; then
  [[ -n "$TTY" ]] || die "say what to do: panel, node, update, uninstall or status (try --help)"
  say ""
  say "${B}Asanspart${N}  ${D}$([[ -x "$BIN" ]] && "$BIN" version 2>/dev/null | head -1)${N}"
  say "   1) نصب پنل                     Install the panel"
  say "   2) نصب نود                     Install a node"
  say "   3) به‌روزرسانی                  Update"
  say "   4) وضعیت و آدرس پنل             Status and panel address"
  say "   5) رمز جدید / خاموش کردن 2FA     New password / turn off 2FA"
  say "   6) ری‌استارت                    Restart"
  say "   7) لاگ                         Logs"
  say "   8) بکاپ                        Backup"
  say "   9) بازگردانی بکاپ               Restore a backup"
  say "  10) حذف پنل                     Remove the panel"
  say "  11) حذف نود                     Remove the node"
  def=1; [[ -x "$BIN" ]] && def=4
  ask "Choose" "$def"
  case "$REPLY" in
    1) CMD=panel ;;
    2) CMD=node ;;
    3) CMD=update ;;
    4) CMD=status ;;
    5) CMD=password ;;
    6) CMD=restart ;;
    7) CMD=logs ;;
    8) CMD=backup ;;
    9) CMD=restore ;;
    10) CMD=uninstall; TARGET=panel ;;
    11) CMD=uninstall; TARGET=node ;;
    *) die "unknown choice: $REPLY" ;;
  esac
fi

case "$CMD" in
  panel) install_panel ;;
  node) install_node ;;
  update) do_update ;;
  uninstall) do_uninstall ;;
  status) do_status ;;
  password) do_password ;;
  restart) do_restart ;;
  logs) do_logs ;;
  backup) do_backup ;;
  restore) do_restore ;;
  menu) exec bash "$LIB_DIR/install.sh" ;;
  all|both) die "use: uninstall all" ;;
esac
