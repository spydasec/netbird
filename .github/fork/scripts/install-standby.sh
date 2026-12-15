#!/usr/bin/env bash
#
# Keeps a standby copy of a NetBird server installed by install-server.sh, and
# switches over to it when the active server fails (active/standby).
#
# The standby is a second machine with Docker. It holds the active server's
# files, volumes and a recent database copy, with the stack stopped. Run setup
# on the active server, in its install directory:
#
#   curl -fsSLO https://github.com/@@GITHUB_OWNER@@/netbird/releases/latest/download/install-standby.sh
#   sudo bash install-standby.sh setup
#
# Not curl | sudo bash: sudo-rs (Ubuntu 26.04) stops a piped script at a prompt.
#
# setup installs this script as netbird-standby on both servers and syncs every
# NETBIRD_STANDBY_INTERVAL minutes (default 5) over SSH:
#   - the install directory (config.yaml with the store encryption key, .env
#     files, Caddyfile, compose file, wasm)
#   - the netbird-server volume (SSH recordings and other server data) and the
#     netbird-caddy volume (certificates)
#   - the database: a pg_dump of the stack's PostgreSQL, or a copy of the SQLite
#     files. An external database (RDS or other) is not copied: both servers
#     use it, so it needs its own redundancy.
#
# When the active server fails, on the standby:
#
#   sudo netbird-standby promote
#
# It stops the old server if it can still reach it, restores the database and
# starts the stack. Traffic then has to reach the standby. setup can configure a
# DNS provider, and promote then points the records at the standby:
#   cloudflare, digitalocean   API token (NETBIRD_DNS_TOKEN); needs curl and jq
#   route53, gcloud            the aws or gcloud CLI, logged in on both servers
#   rfc2136                    dynamic DNS (nsupdate) with a TSIG key, for BIND,
#                              PowerDNS, Knot and the providers that accept it
# Check access any time with: netbird-standby dns check
#
# Credentials:
#   cloudflare     dash.cloudflare.com > My Profile > API Tokens > Create Token,
#                  "Edit zone DNS" template, limited to the zone
#   digitalocean   cloud.digitalocean.com > API > Generate New Token, custom
#                  scopes: domain read and update
#   route53        an IAM user or instance role allowed route53:ListHostedZones,
#                  route53:ChangeResourceRecordSets and route53:GetChange; run
#                  aws configure as root on both servers (or attach the role)
#   gcloud         a service account with the DNS Administrator role; run
#                  gcloud auth activate-service-account --key-file=KEY.json and
#                  gcloud config set project PROJECT as root on both servers
#   rfc2136        on BIND: tsig-keygen -a hmac-sha256 netbird-standby, then
#                  allow it with update-policy in the zone
#
# For anything else (another DNS provider, a floating IP), put an executable
# promote-hook in the install directory (it is synced with the rest). promote
# runs it with NETBIRD_DOMAIN, NETBIRD_PUBLIC_IP (this server's address, from
# setup) and NETBIRD_DNS_RECORDS set, for example:
#
#   #!/bin/sh
#   hcloud floating-ip assign netbird "$(hostname)"           # Hetzner
#   doctl compute floating-ip-action assign 203.0.113.7 "$ID"  # DigitalOcean
#   aws ec2 associate-address --allocation-id eipalloc-... \
#     --instance-id "$ID" --allow-reassociation               # AWS
#
# or a call to your DNS provider's API. Existing peer tunnels keep working
# during the switch; changes made since the last sync are lost.
#
# Automatic promote (opt-in, asked by setup): the standby checks the active
# server every minute, over SSH and over HTTPS on its public IP. When neither
# answers for NETBIRD_STANDBY_AUTO_PROMOTE_AFTER minutes (default 3), it runs
# promote --active-is-down. It first checks that it can reach a reference URL
# itself (https://1.1.1.1, or NETBIRD_STANDBY_AUTO_PROMOTE_CHECK_URL), so a
# standby that lost its own connection does not take over. If the active server is up but cut off from the standby,
# both run until the old one can reach the standby again and stops itself.
# Give both servers static public IPs (on AWS, Elastic IPs): the standby checks
# the address saved by setup, so a changed one looks like a failed server.
#
# Only one server may run at a time. Before each sync the active server asks the
# standby whether it was promoted, and if so stops its own stack, so an old
# server that comes back does not run alongside the new one.
#
# Commands: setup, sync, promote, demote, status, dns check|apply, watch.
#
# Needs root, Docker Compose, rsync and ssh on both servers (sqlite3 too, for a
# SQLite database). The standby is reached as root, or as a user with
# passwordless sudo.

set -euo pipefail

RELEASE_URL="https://github.com/@@GITHUB_OWNER@@/netbird/releases/download/v@@IMAGE_TAG@@"
COMMAND_PATH="/usr/local/sbin/netbird-standby"
CONF="/etc/netbird-standby.conf"
STATE_DIR="/var/lib/netbird-standby"
LOCK="/run/netbird-standby.lock"
UNIT="netbird-standby-sync"
WATCH_UNIT="netbird-standby-watch"
DOWN_SINCE="/var/lib/netbird-standby/active-down-since"
SQLITE_FILES=(store.db events.db idp.db)

log() {
  printf '\n%s\n' "$*"
}

die() {
  echo "ERROR: $*" >&2
  exit 1
}

tty_available() {
  [[ "${NETBIRD_NON_INTERACTIVE:-}" == "true" ]] && return 1
  { true </dev/tty; } 2>/dev/null
}

# read_value ENV_NAME PROMPT [DEFAULT] [OPTIONAL]
read_value() {
  local env_name="$1" prompt="$2" default="${3:-}" optional="${4:-}"
  local value="${!env_name:-}"
  if [[ -n "$value" ]]; then
    printf '%s' "$value"
    return
  fi
  if tty_available; then
    if [[ -n "$default" ]]; then
      printf "%s [%s]: " "$prompt" "$default" >/dev/tty
    else
      printf "%s: " "$prompt" >/dev/tty
    fi
    read -r value </dev/tty
    printf '%s' "${value:-$default}"
    return
  fi
  if [[ -n "$default" || -n "$optional" ]]; then
    printf '%s' "$default"
    return
  fi
  die "$env_name is required in non-interactive mode."
}

# read_secret ENV_NAME PROMPT: like read_value, without echoing what is typed
read_secret() {
  local env_name="$1" prompt="$2" value="${!1:-}"
  if [[ -n "$value" ]]; then
    printf '%s' "$value"
    return
  fi
  tty_available || die "$env_name is required in non-interactive mode."
  printf "%s: " "$prompt" >/dev/tty
  local char
  while IFS= read -rsN1 char </dev/tty; do
    case "$char" in
    $'\n' | $'\r') break ;;
    $'\x7f' | $'\b')
      if [[ -n "$value" ]]; then
        value="${value%?}"
        printf '\b \b' >/dev/tty
      fi
      ;;
    *)
      value+="$char"
      printf '*' >/dev/tty
      ;;
    esac
  done
  printf '\n' >/dev/tty
  printf '%s' "$value"
}

check_dependencies() {
  [[ $EUID -eq 0 ]] || die "Run as root (sudo)."
  local cmd
  for cmd in docker rsync ssh ssh-keygen flock; do
    command -v "$cmd" >/dev/null 2>&1 || die "$cmd is required."
  done
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 (docker compose) is required."
}

load_conf() {
  [[ -f "$CONF" ]] || die "$CONF not found: run setup on the active server first."
  # shellcheck source=/dev/null
  source "$CONF"
  : "${ROLE:?}" "${INSTALL_DIR:?}" "${PEER_HOST:=}" "${PEER_DIR:=$INSTALL_DIR}" "${SSH_KEY:?}"
  : "${INTERVAL:=5}" "${DNS_PROVIDER:=}" "${DNS_RECORDS:=}" "${DNS_TTL:=60}" "${PUBLIC_IP:=}"
  : "${PEER_PUBLIC_IP:=}" "${AUTO_PROMOTE:=false}" "${AUTO_PROMOTE_AFTER:=3}"
  : "${AUTO_PROMOTE_CHECK_URL:=https://1.1.1.1}"
}

# write_conf ROLE INSTALL_DIR PEER_HOST PEER_DIR PUBLIC_IP PEER_PUBLIC_IP -> the
# config file's contents on stdout
write_conf() {
  cat <<EOF
# netbird-standby configuration (written by install-standby.sh)
# ROLE is active on the server that runs NetBird and standby on the other.
ROLE=$1
INSTALL_DIR=$(printf '%q' "$2")
# The other server, as user@host. Empty when this server cannot reach it.
PEER_HOST=$(printf '%q' "$3")
PEER_DIR=$(printf '%q' "$4")
SSH_KEY=$(printf '%q' "$SSH_KEY")
INTERVAL=$INTERVAL

# The standby promotes itself when the active server answers neither SSH nor
# HTTPS for AUTO_PROMOTE_AFTER minutes, if it can reach AUTO_PROMOTE_CHECK_URL.
AUTO_PROMOTE=${AUTO_PROMOTE:-false}
AUTO_PROMOTE_AFTER=${AUTO_PROMOTE_AFTER:-3}
AUTO_PROMOTE_CHECK_URL=$(printf '%q' "${AUTO_PROMOTE_CHECK_URL:-https://1.1.1.1}")

# DNS records promote points at PUBLIC_IP (this server). DNS_PROVIDER is one of
# cloudflare, digitalocean, route53, gcloud, rfc2136, or empty for none.
DNS_PROVIDER=$(printf '%q' "${DNS_PROVIDER:-}")
DNS_RECORDS=$(printf '%q' "${DNS_RECORDS:-}")
DNS_TTL=${DNS_TTL:-60}
PUBLIC_IP=$(printf '%q' "$5")
PEER_PUBLIC_IP=$(printf '%q' "$6")
DNS_TOKEN=$(printf '%q' "${DNS_TOKEN:-}")
DNS_SERVER=$(printf '%q' "${DNS_SERVER:-}")
DNS_TSIG_KEY=$(printf '%q' "${DNS_TSIG_KEY:-}")
EOF
}

set_role() {
  sed -i "s/^ROLE=.*/ROLE=$1/" "$CONF"
  ROLE="$1"
}

ssh_opts() {
  printf '%s\n' -i "$SSH_KEY" -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 -o StrictHostKeyChecking=accept-new
}

# remote COMMAND: runs COMMAND as root on the peer.
remote() {
  local sudo="" opts
  [[ "${PEER_HOST%%@*}" != "root" ]] && sudo="sudo -n "
  mapfile -t opts < <(ssh_opts)
  ssh "${opts[@]}" "$PEER_HOST" "${sudo}bash -c $(printf '%q' "$1")"
}

# push SOURCE DEST [RSYNC ARGS...]: copies SOURCE to DEST on the peer.
push() {
  local src="$1" dest="$2" rsync_path="rsync"
  shift 2
  [[ "${PEER_HOST%%@*}" != "root" ]] && rsync_path="sudo -n rsync"
  rsync -a --delete --rsync-path="$rsync_path" -e "ssh $(ssh_opts | tr '\n' ' ')" "$@" "$src" "${PEER_HOST}:${dest}"
}

public_key() {
  ssh-keygen -y -f "$SSH_KEY"
}

volume_path() {
  docker volume inspect -f '{{.Mountpoint}}' "$1" 2>/dev/null
}

# db_mode: postgres (the stack's own container), external (another server) or sqlite.
db_mode() {
  if grep -q 'container_name: netbird-postgres' "$INSTALL_DIR/docker-compose.yml"; then
    echo postgres
  elif grep -q 'engine: "postgres"' "$INSTALL_DIR/config.yaml"; then
    echo external
  else
    echo sqlite
  fi
}

server_running() {
  [[ "$(docker inspect -f '{{.State.Running}}' netbird-server 2>/dev/null)" == "true" ]]
}

domain() {
  sed -n 's/^ *exposedAddress: *"https:\/\/\([^:"]*\).*/\1/p' "$INSTALL_DIR/config.yaml" | head -1
}

install_command() {
  local self="${BASH_SOURCE[0]:-}"
  if [[ -f "$self" && "$(readlink -f "$self")" == "$COMMAND_PATH" ]]; then
    return
  fi
  if [[ -f "$self" ]]; then
    install -m 755 "$self" "$COMMAND_PATH"
  else
    curl -fsSL --retry 3 -o "${COMMAND_PATH}.part" "${RELEASE_URL}/install-standby.sh" ||
      die "Could not download install-standby.sh from ${RELEASE_URL}."
    install -m 755 "${COMMAND_PATH}.part" "$COMMAND_PATH"
    rm -f "${COMMAND_PATH}.part"
  fi
}

install_timer() {
  cat >"/etc/systemd/system/${UNIT}.service" <<EOF
[Unit]
Description=Sync the NetBird standby server
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${COMMAND_PATH} sync
# A hung sync would block every later sync and the fencing check.
TimeoutStartSec=1h
EOF
  # OnBootSec is short so a failed server that boots again stops itself quickly
  # when the standby has taken over.
  cat >"/etc/systemd/system/${UNIT}.timer" <<EOF
[Unit]
Description=Sync the NetBird standby server every ${INTERVAL} minutes

[Timer]
OnBootSec=1min
OnUnitActiveSec=${INTERVAL}min

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable --now "${UNIT}.timer" >/dev/null
}

disable_timer() {
  systemctl disable --now "${UNIT}.timer" >/dev/null 2>&1 || true
}

# watch_timer on|off: the standby's automatic promote check, every minute.
watch_timer() {
  if [[ "$1" != "on" ]]; then
    systemctl disable --now "${WATCH_UNIT}.timer" >/dev/null 2>&1 || true
    rm -f "$DOWN_SINCE"
    return
  fi
  cat >"/etc/systemd/system/${WATCH_UNIT}.service" <<EOF
[Unit]
Description=Promote the NetBird standby when the active server is down
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${COMMAND_PATH} watch
TimeoutStartSec=30min
EOF
  cat >"/etc/systemd/system/${WATCH_UNIT}.timer" <<EOF
[Unit]
Description=Check the active NetBird server every minute

[Timer]
OnBootSec=2min
OnUnitActiveSec=1min
AccuracySec=10s

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable --now "${WATCH_UNIT}.timer" >/dev/null
}

# wait_for_key shows this server's key until the standby accepts it. Without a
# terminal it exits, and setup is run again once the key is added.
wait_for_key() {
  remote true 2>/dev/null && return
  cat <<EOF

Add this line to ~/.ssh/authorized_keys of ${PEER_HOST%%@*} on the standby:

$(public_key)

EOF
  if ! tty_available; then
    echo "Then run setup again." >&2
    exit 1
  fi
  local answer
  while true; do
    printf 'Press Enter once it is added (or type q to quit): ' >/dev/tty
    read -r answer </dev/tty
    [[ "$answer" == "q" ]] && exit 1
    if remote true 2>/dev/null; then
      echo "The standby accepts the key."
      return
    fi
    echo "The standby still refuses the key; check the line and the user name."
  done
}

cmd_setup() {
  if [[ ! -t 0 && -n "${SUDO_USER:-}" ]] && tty_available && sudo --version 2>/dev/null | grep -q sudo-rs; then
    die "This sudo (sudo-rs) hangs when the script is piped in. Download it first:
  curl -fsSLO ${RELEASE_URL}/install-standby.sh
  sudo bash install-standby.sh setup"
  fi
  [[ -f docker-compose.yml && -f config.yaml ]] ||
    die "Run setup in the NetBird install directory (with docker-compose.yml and config.yaml)."
  INSTALL_DIR="$(pwd)"
  if [[ -f "$CONF" ]]; then
    # shellcheck source=/dev/null
    source "$CONF"
    [[ "$ROLE" == "active" ]] || die "This server is the standby. Run setup on the active server."
  fi
  server_running || die "The NetBird server is not running here; setup runs on the active server."

  PEER_HOST="$(read_value NETBIRD_STANDBY_HOST "Standby server SSH address (root@host or user@host)" "${PEER_HOST:-}")"
  [[ "$PEER_HOST" == *@* ]] || die "Give the standby as user@host."
  PEER_DIR="$(read_value NETBIRD_STANDBY_DIR "Install directory on the standby" "$INSTALL_DIR")"
  INTERVAL="$(read_value NETBIRD_STANDBY_INTERVAL "Sync interval in minutes" "${INTERVAL:-5}")"
  [[ "$INTERVAL" =~ ^[0-9]+$ && "$INTERVAL" -ge 1 ]] || die "The sync interval must be a number of minutes."
  local back_host
  # Required unless explicitly declined: without it promote cannot stop this
  # server, and the admin has to be sure it is down.
  back_host="$(read_value NETBIRD_ACTIVE_HOST \
    "This server's SSH address as the standby reaches it, so promote can stop it (user@host, or none)")"
  if [[ "${back_host,,}" == "none" ]]; then
    back_host=""
  elif [[ "$back_host" != *@* ]]; then
    die "Give this server as user@host, or none."
  fi
  configure_dns "$back_host"
  configure_auto_promote "$back_host"
  [[ "$(db_mode)" == "sqlite" ]] && ! command -v sqlite3 >/dev/null 2>&1 &&
    die "sqlite3 is required to copy the SQLite database (apt install sqlite3)."

  SSH_KEY="${SSH_KEY:-/root/.ssh/netbird-standby}"
  if [[ ! -f "$SSH_KEY" ]]; then
    mkdir -p "$(dirname "$SSH_KEY")"
    ssh-keygen -q -t ed25519 -N "" -C "netbird-standby" -f "$SSH_KEY"
  fi
  wait_for_key
  remote 'command -v rsync >/dev/null && docker compose version >/dev/null' ||
    die "The standby needs Docker Compose and rsync, and passwordless sudo for a non-root user."
  if remote 'docker inspect -f "{{.State.Running}}" netbird-server 2>/dev/null' | grep -q true; then
    die "NetBird is running on the standby. Stop it there first (docker compose down)."
  fi

  log "Installing netbird-standby on both servers..."
  install_command
  push "$COMMAND_PATH" "$COMMAND_PATH"
  write_conf active "$INSTALL_DIR" "$PEER_HOST" "$PEER_DIR" "${PUBLIC_IP:-}" "${PEER_PUBLIC_IP:-}" >"$CONF"
  chmod 600 "$CONF"
  # The standby uses the same key to reach this server during promote.
  remote "install -d -m 700 $(dirname "$SSH_KEY")"
  push "$SSH_KEY" "$SSH_KEY"
  write_conf standby "$PEER_DIR" "$back_host" "$INSTALL_DIR" "${PEER_PUBLIC_IP:-}" "${PUBLIC_IP:-}" | remote "umask 077; mkdir -p $(dirname "$CONF"); cat > $CONF"
  if [[ -n "$back_host" ]]; then
    local user="${back_host%%@*}" home
    home="$(getent passwd "$user" | cut -d: -f6)"
    [[ -n "$home" ]] || die "User $user does not exist here."
    install -d -m 700 -o "$user" "$home/.ssh"
    grep -qxF "$(public_key)" "$home/.ssh/authorized_keys" 2>/dev/null ||
      public_key >>"$home/.ssh/authorized_keys"
    chown "$user" "$home/.ssh/authorized_keys"
    chmod 600 "$home/.ssh/authorized_keys"
  fi

  if [[ "$AUTO_PROMOTE" == "true" ]]; then
    remote 'command -v curl >/dev/null' || die "Automatic promote needs curl on the standby."
    check_watch_reaches_active "$back_host"
    remote "$COMMAND_PATH watch-timer on"
  else
    remote "$COMMAND_PATH watch-timer off"
  fi

  if [[ -n "${DNS_PROVIDER:-}" ]]; then
    log "Checking DNS access from the standby..."
    remote "$COMMAND_PATH dns check" ||
      die "The standby cannot update DNS. Fix that there (credentials, tools), then run setup again."
  fi

  log "Copying the first sync to the standby..."
  load_conf
  cmd_sync_unlocked
  install_timer

  cat <<EOF

==========================================
Standby ready
==========================================

Standby: ${PEER_HOST} (${PEER_DIR}), synced every ${INTERVAL} minutes.
Check:   sudo netbird-standby status

When this server fails, run on the standby:
  sudo netbird-standby promote

EOF
  [[ "$AUTO_PROMOTE" == "true" ]] && cat <<EOF
The standby promotes itself when this server answers neither SSH nor HTTPS for
${AUTO_PROMOTE_AFTER} minutes. Its checks: journalctl -u ${WATCH_UNIT}
Keep this server's address static (an Elastic IP on AWS): if ${PUBLIC_IP}
changes, the standby takes this server for down and promotes itself.

EOF
  if [[ -n "${DNS_PROVIDER:-}" ]]; then
    echo "promote points ${DNS_RECORDS// /, } at the promoted server through ${DNS_PROVIDER}."
  else
    cat <<EOF
Then point $(domain) at the standby, or run setup again and choose a DNS
provider, or add an executable promote-hook to ${INSTALL_DIR}.
EOF
  fi
  [[ -z "$back_host" ]] && cat <<EOF

No address was given for the standby to reach this server, so promote cannot
stop it: make sure it is down before promoting.
EOF
  [[ "$(db_mode)" == "external" ]] && cat <<EOF

The database is external and is not copied: both servers use it, so give it its
own redundancy (for example RDS Multi-AZ).
EOF
  echo "=========================================="
}

# check_watch_reaches_active BACK_HOST: the standby must reach this server the
# way watch does, or automatic promote would take it for down.
check_watch_reaches_active() {
  local back_host="$1" d ssh_ok=true https_ok=true code
  d="$(domain)"
  log "Checking that the standby reaches this server..."
  remote "ssh $(ssh_opts | tr '\n' ' ') $back_host true" >/dev/null 2>&1 || ssh_ok=false
  code="$(remote "curl -sk -o /dev/null -w '%{http_code}' --max-time 10 --resolve ${d}:443:${PUBLIC_IP} https://${d}/relay" 2>/dev/null)" || true
  [[ "$code" =~ ^[1-4][0-9][0-9]$ ]] || https_ok=false
  [[ "$ssh_ok" == "true" || "$https_ok" == "true" ]] ||
    die "The standby reaches this server neither over SSH (${back_host}) nor over HTTPS at ${PUBLIC_IP}: automatic promote would take it for down. Check the addresses and firewall, then run setup again."
  [[ "$ssh_ok" == "true" ]] || echo "WARNING: the standby cannot SSH to ${back_host}; promote cannot stop this server." >&2
  [[ "$https_ok" == "true" ]] || echo "WARNING: the standby cannot reach this server over HTTPS at ${PUBLIC_IP}; check this server's public IP." >&2
  [[ "$ssh_ok" == "false" || "$https_ok" == "false" ]] || echo "SSH and HTTPS both answer."
}

# fence_if_replaced stops this server when the standby reports it was promoted.
fence_if_replaced() {
  local state
  state="$(remote "$COMMAND_PATH state" 2>/dev/null)" || die "Cannot reach the standby ${PEER_HOST}."
  [[ "$state" == "role=active"* ]] || return 0
  echo "The standby ${PEER_HOST} was promoted. Stopping NetBird here to avoid two active servers." >&2
  (cd "$INSTALL_DIR" && docker compose down) || true
  set_role standby
  disable_timer
  exit 1
}

dump_database() {
  local out="$1"
  case "$(db_mode)" in
  postgres)
    local user db
    user="$(sed -n 's/^POSTGRES_USER=//p' "$INSTALL_DIR/postgres.env")"
    db="$(sed -n 's/^POSTGRES_DB=//p' "$INSTALL_DIR/postgres.env")"
    docker exec netbird-postgres pg_dump -U "${user:-netbird}" -d "${db:-netbird}" -Fc >"$out/netbird.dump"
    ;;
  sqlite)
    local data f
    data="$(volume_path netbird-server)"
    for f in "${SQLITE_FILES[@]}"; do
      if [[ -f "$data/$f" ]]; then
        sqlite3 "$data/$f" ".backup '$out/$f'"
      fi
    done
    ;;
  esac
}

cmd_sync_unlocked() {
  [[ "$ROLE" == "active" ]] || die "Sync runs on the active server."
  fence_if_replaced
  server_running || die "NetBird is not running here; nothing to sync."

  local tmp
  tmp="$(mktemp -d)"
  # Expanded now and cleared after use, so it does not fire on later returns.
  trap "rm -rf '$tmp'; trap - RETURN" RETURN
  dump_database "$tmp"

  local dir
  dir="$(printf '%q' "$PEER_DIR")"
  remote "mkdir -p $dir $STATE_DIR/db.new"
  push "$INSTALL_DIR/" "$PEER_DIR/"
  # Pull images the standby lacks (after an upgrade here), and let Compose
  # create the volumes on first sync. The containers are removed again.
  remote "cd $dir && missing=\$(docker compose config --images | while read -r i; do docker image inspect \"\$i\" >/dev/null 2>&1 || echo \"\$i\"; done) && { [ -z \"\$missing\" ] || { echo 'Pulling images on the standby...'; out=\$(docker compose pull -q 2>&1) || { echo \"\$out\" >&2; exit 1; }; }; } && { docker volume inspect netbird-server netbird-caddy >/dev/null 2>&1 || { docker compose create >/dev/null 2>&1 && docker compose rm -f >/dev/null 2>&1; }; }"
  local vol dest
  for vol in netbird-server netbird-caddy netbird-proxy; do
    [[ -n "$(volume_path "$vol")" ]] || continue
    dest="$(remote "docker volume inspect -f '{{.Mountpoint}}' $vol")"
    # The SQLite files are copied consistently through the database copy.
    push "$(volume_path "$vol")/" "$dest/" --exclude='*.db' --exclude='*.db-wal' --exclude='*.db-shm'
  done
  push "$tmp/" "$STATE_DIR/db.new/"
  # Swap in the new database copy only once it arrived whole.
  remote "rm -rf $STATE_DIR/db && mv $STATE_DIR/db.new $STATE_DIR/db && date -u +%s > $STATE_DIR/last-sync"
  echo "Synced to ${PEER_HOST} at $(date -u '+%Y-%m-%d %H:%M:%S UTC')."
}

cmd_sync() {
  load_conf
  exec 9>"$LOCK"
  flock -n 9 || die "Another sync is running."
  cmd_sync_unlocked
}

# stop_old_active stops the previous active server, or makes sure the admin knows it is down.
stop_old_active() {
  if [[ -n "$PEER_HOST" ]] && remote true 2>/dev/null; then
    log "Stopping NetBird on ${PEER_HOST}..."
    remote "$COMMAND_PATH demote" || die "Could not stop NetBird on ${PEER_HOST}."
    return
  fi
  [[ " $* " == *" --active-is-down "* ]] && return
  tty_available || die "Cannot reach the active server. Make sure it is down, then run: netbird-standby promote --active-is-down"
  local answer
  printf 'Cannot reach the active server. Is it down and will it stay down? Type yes: ' >/dev/tty
  read -r answer </dev/tty
  [[ "$answer" == "yes" ]] || die "Not promoted."
}

restore_database() {
  local db="$STATE_DIR/db"
  case "$(db_mode)" in
  postgres)
    [[ -f "$db/netbird.dump" ]] || die "No database copy in $db."
    local user name i
    user="$(sed -n 's/^POSTGRES_USER=//p' "$INSTALL_DIR/postgres.env")"
    name="$(sed -n 's/^POSTGRES_DB=//p' "$INSTALL_DIR/postgres.env")"
    docker compose up -d postgres
    for ((i = 0; i < 60; i++)); do
      [[ "$(docker inspect -f '{{.State.Health.Status}}' netbird-postgres 2>/dev/null)" == "healthy" ]] && break
      sleep 2
    done
    docker exec -i netbird-postgres pg_restore -U "${user:-netbird}" -d "${name:-netbird}" \
      --clean --if-exists --no-owner --single-transaction --exit-on-error <"$db/netbird.dump"
    ;;
  sqlite)
    local data f
    data="$(volume_path netbird-server)"
    for f in "${SQLITE_FILES[@]}"; do
      [[ -f "$db/$f" ]] || continue
      rm -f "$data/$f-wal" "$data/$f-shm"
      cp "$db/$f" "$data/$f"
    done
    ;;
  esac
}

# start_crowdsec registers Caddy's and the reverse proxy's bouncer keys with the
# standby's CrowdSec before they start. Its database is not synced, so it does
# not know the keys install-server.sh created.
start_crowdsec() {
  grep -q 'container_name: netbird-crowdsec' docker-compose.yml || return 0
  docker compose up -d crowdsec
  local i
  for ((i = 0; i < 60; i++)); do
    docker exec netbird-crowdsec cscli lapi status >/dev/null 2>&1 && break
    sleep 2
  done
  local name file var key
  for name in caddy:caddy.env:CADDY_CROWDSEC_API_KEY netbird-proxy:proxy.env:NB_PROXY_CROWDSEC_API_KEY; do
    IFS=: read -r name file var <<<"$name"
    [[ -f "$file" ]] || continue
    key="$(sed -n "s/^${var}=//p" "$file")"
    [[ -n "$key" ]] || continue
    docker exec netbird-crowdsec cscli bouncers delete "$name" >/dev/null 2>&1 || true
    docker exec netbird-crowdsec cscli bouncers add "$name" -k "$key" >/dev/null ||
      die "Could not register the ${name} bouncer with CrowdSec."
  done
}

# run_promote_hook runs the install directory's promote-hook, which moves traffic
# (a floating IP or a DNS record) to this server.
run_promote_hook() {
  local hook="$INSTALL_DIR/promote-hook"
  [[ -x "$hook" ]] || return 1
  log "Running ${hook}..."
  if ! NETBIRD_DOMAIN="$(domain)" NETBIRD_PUBLIC_IP="${PUBLIC_IP:-}" \
    NETBIRD_DNS_RECORDS="${DNS_RECORDS:-$(domain)}" "$hook"; then
    echo "WARNING: ${hook} failed; move traffic to this server by hand." >&2
    return 1
  fi
}

# --- DNS ------------------------------------------------------------------
# promote points DNS_RECORDS (A records) at this server's PUBLIC_IP through
# DNS_PROVIDER. Other providers: use promote-hook.

DNS_PROVIDERS="cloudflare digitalocean route53 gcloud rfc2136"

# dns_zones NAME: the names NAME could be a zone of, longest first.
dns_zones() {
  local name="${1#\*.}"
  while [[ "$name" == *.* ]]; do
    echo "$name"
    name="${name#*.}"
  done
}

# http_api METHOD URL [BODY]: a JSON API call with DNS_TOKEN as bearer token.
# The token goes through curl's config on stdin, not the command line.
http_api() {
  local args=(-sS --max-time 20 -X "$1" -H "Content-Type: application/json" "$2")
  [[ -n "${3:-}" ]] && args+=(--data "$3")
  printf 'header = "Authorization: Bearer %s"\n' "$DNS_TOKEN" | curl -K - "${args[@]}"
}

urlencode_name() {
  printf '%s' "${1//\*/%2A}"
}

# dns_cloudflare check|apply NAME IP
dns_cloudflare() {
  local mode="$1" name="$2" ip="$3" api="https://api.cloudflare.com/client/v4" zone="" z rec resp
  for z in $(dns_zones "$name"); do
    zone="$(http_api GET "$api/zones?name=$z" | jq -r '.result[0].id // empty')"
    [[ -n "$zone" ]] && break
  done
  [[ -n "$zone" ]] || die "Cloudflare: no zone for $name that this token can see."
  rec="$(http_api GET "$api/zones/$zone/dns_records?type=A&name=$(urlencode_name "$name")" | jq -r '.result[0].id // empty')"
  [[ -n "$rec" ]] || die "Cloudflare: no A record named $name."
  [[ "$mode" == "apply" ]] || return 0
  resp="$(http_api PATCH "$api/zones/$zone/dns_records/$rec" "{\"content\":\"$ip\",\"ttl\":$DNS_TTL}")"
  [[ "$(jq -r '.success' <<<"$resp")" == "true" ]] ||
    die "Cloudflare: updating $name failed: $(jq -c '.errors' <<<"$resp")"
}

# dns_digitalocean check|apply NAME IP
dns_digitalocean() {
  local mode="$1" name="$2" ip="$3" api="https://api.digitalocean.com/v2" zone="" z rec resp
  for z in $(dns_zones "$name"); do
    if [[ "$(http_api GET "$api/domains/$z" | jq -r '.domain.name // empty')" == "$z" ]]; then
      zone="$z"
      break
    fi
  done
  [[ -n "$zone" ]] || die "DigitalOcean: no domain for $name that this token can see."
  rec="$(http_api GET "$api/domains/$zone/records?type=A&name=$(urlencode_name "$name")" | jq -r '.domain_records[0].id // empty')"
  [[ -n "$rec" ]] || die "DigitalOcean: no A record named $name."
  [[ "$mode" == "apply" ]] || return 0
  resp="$(http_api PATCH "$api/domains/$zone/records/$rec" "{\"data\":\"$ip\",\"ttl\":$DNS_TTL}")"
  [[ "$(jq -r '.domain_record.data // empty' <<<"$resp")" == "$ip" ]] ||
    die "DigitalOcean: updating $name failed: $resp"
}

# dns_route53 check|apply NAME IP: uses the aws CLI and its credentials.
dns_route53() {
  local mode="$1" name="$2" ip="$3" zone="" z
  for z in $(dns_zones "$name"); do
    zone="$(aws route53 list-hosted-zones-by-name --dns-name "$z" --max-items 1 \
      --query "HostedZones[?Name=='${z}.'].Id" --output text 2>/dev/null)" || zone=""
    [[ -n "$zone" && "$zone" != "None" ]] && break
    zone=""
  done
  [[ -n "$zone" ]] || die "Route 53: no hosted zone for $name (check the aws CLI credentials)."
  [[ "$mode" == "apply" ]] || return 0
  aws route53 change-resource-record-sets --hosted-zone-id "$zone" --change-batch \
    "{\"Changes\":[{\"Action\":\"UPSERT\",\"ResourceRecordSet\":{\"Name\":\"$name\",\"Type\":\"A\",\"TTL\":$DNS_TTL,\"ResourceRecords\":[{\"Value\":\"$ip\"}]}}]}" \
    >/dev/null || die "Route 53: updating $name failed."
}

# dns_gcloud check|apply NAME IP: Google Cloud DNS through the gcloud CLI.
dns_gcloud() {
  local mode="$1" name="$2" ip="$3" zone="" z
  for z in $(dns_zones "$name"); do
    zone="$(gcloud dns managed-zones list --filter="dnsName=${z}." --format="value(name)" 2>/dev/null | head -1)"
    [[ -n "$zone" ]] && break
  done
  [[ -n "$zone" ]] || die "Google Cloud DNS: no managed zone for $name (check gcloud's login and project)."
  gcloud dns record-sets describe "${name}." --type=A --zone="$zone" >/dev/null 2>&1 ||
    die "Google Cloud DNS: no A record named $name."
  [[ "$mode" == "apply" ]] || return 0
  gcloud dns record-sets update "${name}." --type=A --zone="$zone" --rrdatas="$ip" --ttl="$DNS_TTL" \
    >/dev/null || die "Google Cloud DNS: updating $name failed."
}

# dns_rfc2136 check|apply NAME IP: dynamic DNS update (nsupdate) signed with the
# TSIG key DNS_TSIG_KEY, given as algorithm:name:secret.
dns_rfc2136() {
  local mode="$1" name="$2" ip="$3" alg key secret keyfile
  [[ -n "${DNS_SERVER:-}" ]] || die "RFC 2136: DNS_SERVER (the primary name server) is not set."
  IFS=: read -r alg key secret <<<"${DNS_TSIG_KEY:-}"
  [[ -n "$alg" && -n "$key" && -n "$secret" ]] || die "RFC 2136: DNS_TSIG_KEY must be algorithm:name:secret."
  [[ "$mode" == "apply" ]] || return 0
  # A key file keeps the secret off the command line.
  keyfile="$(mktemp)"
  printf 'key "%s" {\n  algorithm %s;\n  secret "%s";\n};\n' "$key" "$alg" "$secret" >"$keyfile"
  if ! printf 'server %s\nupdate delete %s. A\nupdate add %s. %s A %s\nsend\n' \
    "$DNS_SERVER" "$name" "$name" "$DNS_TTL" "$ip" | nsupdate -k "$keyfile"; then
    rm -f "$keyfile"
    die "RFC 2136: updating $name on $DNS_SERVER failed."
  fi
  rm -f "$keyfile"
}

dns_tools() {
  case "$DNS_PROVIDER" in
  cloudflare | digitalocean) echo "curl jq" ;;
  route53) echo aws ;;
  gcloud) echo gcloud ;;
  rfc2136) echo nsupdate ;;
  esac
}

# dns_run check|apply: checks or updates every record. check changes nothing.
dns_run() {
  local mode="$1" tool name
  [[ -n "${DNS_PROVIDER:-}" ]] || return 0
  [[ " $DNS_PROVIDERS " == *" $DNS_PROVIDER "* ]] || die "Unknown DNS_PROVIDER $DNS_PROVIDER."
  for tool in $(dns_tools); do
    command -v "$tool" >/dev/null 2>&1 || die "DNS_PROVIDER=$DNS_PROVIDER needs $tool on $(hostname)."
  done
  [[ -n "${PUBLIC_IP:-}" ]] || die "PUBLIC_IP (this server's public address) is not set in $CONF."
  for name in $DNS_RECORDS; do
    "dns_${DNS_PROVIDER}" "$mode" "$name" "$PUBLIC_IP"
    [[ "$mode" == "apply" ]] && echo "DNS: $name -> $PUBLIC_IP"
  done
  return 0
}

cmd_dns() {
  load_conf
  [[ -n "${DNS_PROVIDER:-}" ]] || die "No DNS_PROVIDER is set in $CONF."
  case "${1:-check}" in
  check)
    dns_run check
    echo "DNS ($DNS_PROVIDER): can update ${DNS_RECORDS// /, } to $PUBLIC_IP from $(hostname)."
    ;;
  apply) dns_run apply ;;
  *) die "Usage: netbird-standby dns check|apply" ;;
  esac
}

is_ipv4() {
  [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]
}

# configure_dns asks for the DNS provider and both servers' public addresses.
# dns_credentials_hint: says where to get the provider's credentials
dns_credentials_hint() {
  case "$DNS_PROVIDER" in
  cloudflare) echo "Create the token at dash.cloudflare.com > My Profile > API Tokens > Create Token, template \"Edit zone DNS\", limited to your zone." ;;
  digitalocean) echo "Create the token at cloud.digitalocean.com > API > Generate New Token, custom scopes: domain read and update." ;;
  route53) echo "Uses the aws CLI as root on both servers: run aws configure (or attach an instance role) with route53:ListHostedZones, ChangeResourceRecordSets and GetChange." ;;
  gcloud) echo "Uses the gcloud CLI as root on both servers: a service account with the DNS Administrator role, activated with gcloud auth activate-service-account, and gcloud config set project." ;;
  rfc2136) echo "On BIND, create the key with tsig-keygen -a hmac-sha256 netbird-standby and allow it with update-policy in the zone." ;;
  esac
}

configure_dns() {
  local back_host="$1" default
  # Asked even without a DNS provider: promote-hook receives the address.
  default=""
  is_ipv4 "${back_host#*@}" && default="${back_host#*@}"
  # The address just entered wins over the saved one, which may be out of date.
  PUBLIC_IP="$(read_value NETBIRD_PUBLIC_IP "Public IP of this server (the active one), where DNS points while it is active" "${default:-$PUBLIC_IP}")"
  default=""
  is_ipv4 "${PEER_HOST#*@}" && default="${PEER_HOST#*@}"
  PEER_PUBLIC_IP="$(read_value NETBIRD_STANDBY_PUBLIC_IP "Public IP of the standby, where DNS points after promote" "${default:-$PEER_PUBLIC_IP}")"
  is_ipv4 "$PUBLIC_IP" && is_ipv4 "$PEER_PUBLIC_IP" || die "Give both public addresses as IPv4 addresses."

  DNS_PROVIDER="$(read_value NETBIRD_DNS_PROVIDER \
    "Update DNS on promote with: ${DNS_PROVIDERS// /, }, or none (promote-hook or by hand)" "${DNS_PROVIDER:-none}")"
  DNS_PROVIDER="${DNS_PROVIDER,,}"
  if [[ "$DNS_PROVIDER" == "none" ]]; then
    DNS_PROVIDER=""
    return
  fi
  [[ " $DNS_PROVIDERS " == *" $DNS_PROVIDER "* ]] || die "Unknown DNS provider $DNS_PROVIDER."
  local proxy_domain
  proxy_domain="$(sed -n 's/^NB_PROXY_DOMAIN=//p' "$INSTALL_DIR/proxy.env" 2>/dev/null | head -1)"
  if [[ -n "$proxy_domain" ]]; then
    echo "Reverse proxy services (*.${proxy_domain}) move with $(domain) if *.${proxy_domain} is a CNAME"
    echo "to $(domain). If it is an A record, add it to the list below."
  fi
  DNS_RECORDS="$(read_value NETBIRD_DNS_RECORDS \
    "A records to point at the promoted server (space-separated)" "${DNS_RECORDS:-$(domain)}")"
  DNS_TTL="$(read_value NETBIRD_DNS_TTL "TTL for those records, in seconds" "${DNS_TTL:-60}")"
  [[ "$DNS_TTL" =~ ^[0-9]+$ ]] || die "The TTL must be a number of seconds."
  case "$DNS_PROVIDER" in
  cloudflare | digitalocean)
    if [[ -n "${NETBIRD_DNS_TOKEN:-}" || -z "${DNS_TOKEN:-}" ]]; then
      [[ -n "${NETBIRD_DNS_TOKEN:-}" ]] || dns_credentials_hint
      DNS_TOKEN="$(read_secret NETBIRD_DNS_TOKEN "${DNS_PROVIDER} API token")"
    else
      echo "Using the saved ${DNS_PROVIDER} API token."
    fi
    ;;
  route53 | gcloud) dns_credentials_hint ;;
  rfc2136)
    DNS_SERVER="$(read_value NETBIRD_DNS_SERVER "Primary name server to send updates to" "${DNS_SERVER:-}")"
    if [[ -n "${NETBIRD_DNS_TSIG_KEY:-}" || -z "${DNS_TSIG_KEY:-}" ]]; then
      [[ -n "${NETBIRD_DNS_TSIG_KEY:-}" ]] || dns_credentials_hint
      DNS_TSIG_KEY="$(read_secret NETBIRD_DNS_TSIG_KEY "TSIG key (algorithm:name:secret)")"
    else
      echo "Using the saved TSIG key."
    fi
    ;;
  esac
  log "Checking DNS access from this server..."
  dns_run check
  echo "DNS access works here."
}

cmd_promote() {
  load_conf
  exec 9>"$LOCK"
  flock -n 9 || die "Another netbird-standby command is running."
  promote "$@"
}

promote() {
  [[ "$ROLE" == "standby" ]] || die "This server is already active."
  [[ -f "$STATE_DIR/last-sync" ]] || die "This standby was never synced."
  stop_old_active "$@"

  local age=$(($(date +%s) - $(cat "$STATE_DIR/last-sync")))
  log "Promoting this server (last sync $((age / 60)) minutes ago)..."
  cd "$INSTALL_DIR"
  restore_database
  set_role active
  watch_timer off
  start_crowdsec
  docker compose up -d
  local i
  for ((i = 0; i < 90; i++)); do
    [[ "$(docker inspect -f '{{.State.Health.Status}}' netbird-server 2>/dev/null)" == "healthy" ]] && break
    sleep 2
  done
  [[ "$(docker inspect -f '{{.State.Health.Status}}' netbird-server 2>/dev/null)" == "healthy" ]] ||
    die "The NetBird server did not become healthy. Check: docker logs netbird-server"

  local moved="no"
  if [[ -n "$DNS_PROVIDER" ]]; then
    log "Pointing DNS at this server..."
    # In a subshell: a DNS failure must not undo a promote that already worked.
    if (dns_run apply); then
      moved="yes"
    else
      echo "WARNING: the DNS update failed; point ${DNS_RECORDS// /, } at ${PUBLIC_IP} by hand." >&2
    fi
  fi
  run_promote_hook && moved="yes"
  cat <<EOF

==========================================
This server is now active
==========================================
EOF
  if [[ "$moved" == "yes" ]]; then
    echo "Traffic now points here (DNS changes take up to their TTL to reach every client)."
  else
    echo "Point $(domain) at this server's address."
  fi
  cat <<EOF
Peers reconnect within about 5 minutes, once their DNS cache expires.

If a browser or device still reaches the old server, flush its DNS cache:
  Linux    sudo resolvectl flush-caches
  macOS    sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder
  Windows  ipconfig /flushdns
  Chrome   chrome://net-internals/#dns > Clear host cache
A router that caches DNS can hold the old address until the old TTL runs out.

To have a standby again, once the old server is back (and stopped), run here:
  sudo netbird-standby setup
in ${INSTALL_DIR}, giving the old server as the standby.
==========================================
EOF
}

# configure_auto_promote sets AUTO_PROMOTE, AUTO_PROMOTE_AFTER and AUTO_PROMOTE_CHECK_URL.
configure_auto_promote() {
  local back_host="$1" answer
  answer="$(read_value NETBIRD_STANDBY_AUTO_PROMOTE \
    "Promote the standby automatically when this server answers neither SSH nor HTTPS? (y/n)" \
    "$([[ "${AUTO_PROMOTE:-false}" == "true" ]] && echo y || echo n)")"
  case "${answer,,}" in
    y | yes | true | 1) AUTO_PROMOTE=true ;;
    n | no | false | 0 | "") AUTO_PROMOTE=false ;;
    *) die "NETBIRD_STANDBY_AUTO_PROMOTE must be yes or no, got: $answer" ;;
  esac
  [[ "$AUTO_PROMOTE" == "true" ]] || return 0
  [[ -n "$back_host" ]] || die "Automatic promote needs this server's SSH address, to check it and stop it."
  command -v curl >/dev/null 2>&1 || die "Automatic promote needs curl."
  AUTO_PROMOTE_AFTER="$(read_value NETBIRD_STANDBY_AUTO_PROMOTE_AFTER \
    "Minutes without an answer before the standby takes over" "${AUTO_PROMOTE_AFTER:-3}")"
  [[ "$AUTO_PROMOTE_AFTER" =~ ^[0-9]+$ && "$AUTO_PROMOTE_AFTER" -ge 2 ]] ||
    die "Wait at least 2 minutes before promoting automatically."
  # Not asked: the default suits nearly everyone. Set the variable to override it.
  AUTO_PROMOTE_CHECK_URL="${NETBIRD_STANDBY_AUTO_PROMOTE_CHECK_URL:-${AUTO_PROMOTE_CHECK_URL:-https://1.1.1.1}}"
  [[ "$AUTO_PROMOTE_CHECK_URL" == https://* ]] || die "NETBIRD_STANDBY_AUTO_PROMOTE_CHECK_URL must start with https://."
}

# reaches URL [CURL ARGS...]: any HTTP answer below 500 counts. A 5xx from Caddy
# means the server behind it is down.
reaches() {
  local code
  code="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 "${@:2}" "$1" 2>/dev/null)" || true
  [[ "$code" =~ ^[1-4][0-9][0-9]$ ]]
}

# active_answers succeeds when the active server answers over SSH, or its
# NetBird server answers HTTPS on its public IP.
active_answers() {
  remote "$COMMAND_PATH state" >/dev/null 2>&1 && return 0
  local d
  d="$(domain)"
  [[ -n "$d" && -n "$PEER_PUBLIC_IP" ]] || return 1
  reaches "https://${d}/relay" --resolve "${d}:443:${PEER_PUBLIC_IP}"
}

# cmd_watch runs every minute on the standby and promotes it once the active
# server has been down for AUTO_PROMOTE_AFTER minutes.
cmd_watch() {
  load_conf
  if [[ "$ROLE" != "standby" || "$AUTO_PROMOTE" != "true" ]]; then
    rm -f "$DOWN_SINCE"
    return
  fi
  exec 9>"$LOCK"
  flock -n 9 || return 0
  if active_answers; then
    [[ -f "$DOWN_SINCE" ]] && echo "The active server answers again."
    rm -f "$DOWN_SINCE"
    return
  fi
  if ! reaches "$AUTO_PROMOTE_CHECK_URL"; then
    echo "The active server does not answer, but neither does ${AUTO_PROMOTE_CHECK_URL}: this standby may be the one offline. Not promoting."
    rm -f "$DOWN_SINCE"
    return
  fi
  local now since
  now="$(date +%s)"
  mkdir -p "$STATE_DIR"
  [[ -f "$DOWN_SINCE" ]] || echo "$now" >"$DOWN_SINCE"
  since="$(cat "$DOWN_SINCE")"
  if ((now - since < AUTO_PROMOTE_AFTER * 60)); then
    echo "The active server has not answered SSH or HTTPS for $((now - since))s; promoting after $((AUTO_PROMOTE_AFTER * 60))s."
    return
  fi
  echo "The active server has not answered for $((now - since))s. Promoting this standby."
  rm -f "$DOWN_SINCE"
  promote --active-is-down
}

cmd_demote() {
  load_conf
  log "Stopping NetBird here; this server becomes a standby."
  (cd "$INSTALL_DIR" && docker compose down)
  disable_timer
  set_role standby
}

cmd_state() {
  load_conf
  local running="no"
  server_running && running="yes"
  echo "role=${ROLE} running=${running}"
}

cmd_status() {
  load_conf
  local running="no"
  server_running && running="yes"
  echo "Role:        ${ROLE}"
  echo "NetBird:     running=${running}"
  echo "Database:    $(db_mode)"
  echo "Other host:  ${PEER_HOST:-none}"
  if [[ -z "$DNS_PROVIDER" ]]; then
    echo "DNS:         none"
  elif [[ "$ROLE" == "active" ]]; then
    echo "DNS:         ${DNS_PROVIDER} (${DNS_RECORDS} -> ${PUBLIC_IP}, this server)"
  else
    echo "DNS:         ${DNS_PROVIDER} (on promote: ${DNS_RECORDS} -> ${PUBLIC_IP}, this server)"
  fi
  if [[ "$ROLE" == "standby" ]]; then
    if [[ "$AUTO_PROMOTE" == "true" ]] && systemctl is-active --quiet "${WATCH_UNIT}.timer"; then
      local down=""
      [[ -f "$DOWN_SINCE" ]] && down=", active down for $(($(date +%s) - $(cat "$DOWN_SINCE")))s"
      echo "Auto promote: on (after ${AUTO_PROMOTE_AFTER} minutes${down})"
    else
      echo "Auto promote: off"
    fi
  fi
  if [[ "$ROLE" == "standby" && -f "$STATE_DIR/last-sync" ]]; then
    echo "Last sync:   $((($(date +%s) - $(cat "$STATE_DIR/last-sync")) / 60)) minutes ago"
  elif [[ "$ROLE" == "active" ]]; then
    echo "Sync timer:  $(systemctl is-active "${UNIT}.timer" 2>/dev/null || true)"
    if [[ -n "$PEER_HOST" ]]; then
      echo "Standby:     $(remote "$COMMAND_PATH state" 2>/dev/null || echo unreachable)"
    fi
  fi
}

usage() {
  cat <<EOF
Usage: netbird-standby COMMAND

  setup                      pair this (active) server with a standby; run it in
                             the install directory
  sync                       copy this server to the standby now (the timer does
                             it every few minutes)
  promote [--active-is-down] make this standby the active server; stops the old
                             one if reachable and points DNS here
  demote                     stop NetBird here and make this server a standby
  status                     show this server's role, DNS and sync state
  dns check|apply            test DNS access, or point the records here
  watch                      check the active server and promote this standby
                             if it is down (the watch timer runs it)
EOF
}

main() {
  local cmd="${1:-help}"
  shift || true
  case "$cmd" in
  -h | --help | help)
    usage
    return
    ;;
  setup | sync | promote | demote | state | status | dns | watch | watch-timer) ;;
  *)
    usage >&2
    die "Unknown command $cmd."
    ;;
  esac
  check_dependencies
  case "$cmd" in
  setup) cmd_setup ;;
  sync) cmd_sync ;;
  promote) cmd_promote "$@" ;;
  demote) cmd_demote ;;
  state) cmd_state ;;
  status) cmd_status ;;
  dns) cmd_dns "$@" ;;
  watch) cmd_watch ;;
  watch-timer) watch_timer "${1:-}" ;;
  esac
}

main "$@"
