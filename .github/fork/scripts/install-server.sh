#!/usr/bin/env bash
#
# Installs a self-hosted NetBird server with Docker Compose: the combined
# NetBird server (management, signal, relay, STUN, embedded identity provider)
# and the dashboard behind Caddy, which obtains Let's Encrypt certificates.
#
# Optional, asked during install (or set with the variables below):
#   PostgreSQL     database for the server instead of SQLite: run in Docker
#                  Compose (default), or an external server such as RDS: asked
#                  for host, port, database, user, password and SSL mode, or
#                  given whole as NETBIRD_POSTGRES_DSN
#   Reverse proxy  publishes services on *.<proxy domain> (default: the NetBird
#                  domain); needs a wildcard DNS record
#   CrowdSec       blocks malicious IPs and attacks at Caddy, and can restrict
#                  the dashboard to (or block) countries. Reverse proxy services
#                  turn it on one by one (CrowdSec IP Reputation in their access
#                  control settings)
#   MCP            an endpoint at https://<domain>/api/mcp for AI assistants,
#                  read-only by default
#   Agent Network  the dashboard's Agent Network pages (AI providers, policies,
#                  usage and logs); needs the reverse proxy. Off by default
#
# Cloud federation is enabled without asking: the server is an OIDC issuer at
# https://<domain>/federation, so peers can get short-lived AWS, GCP and Azure
# credentials (Cloud Access in the dashboard). Set
# NETBIRD_ENABLE_CLOUD_FEDERATION=false to leave it off.
#
# Interactive:
#
#   curl -fsSL https://github.com/@@GITHUB_OWNER@@/netbird/releases/latest/download/install-server.sh | bash
#
# Non-interactive:
#
#   curl -fsSL https://github.com/@@GITHUB_OWNER@@/netbird/releases/latest/download/install-server.sh | \
#     NETBIRD_DOMAIN=netbird.example.com \
#     NETBIRD_ENABLE_POSTGRES=true \
#     NETBIRD_POSTGRES_DSN='host=db.example.com user=netbird password=... dbname=netbird sslmode=require' \
#     NETBIRD_ENABLE_PROXY=true \
#     NETBIRD_PROXY_DOMAIN=apps.example.com \
#     NETBIRD_ENABLE_CROWDSEC=true \
#     NETBIRD_ALLOWED_COUNTRIES=US,CA \
#     NETBIRD_ENABLE_MCP=true \
#     NETBIRD_MCP_TOOLS=read-only \
#     NETBIRD_AGENT_NETWORK=on \
#     bash
#
# Browser client: the dashboard's browser SSH and RDP run the NetBird client
# as WebAssembly. The installer downloads this release's build and Caddy
# serves it at https://<domain>/wasm/, so the browser client matches the
# server. Set NETBIRD_WASM_PATH to a URL to load it from elsewhere instead.
#
# Country filtering: NETBIRD_ALLOWED_COUNTRIES (only these may open the
# dashboard) or NETBIRD_BLOCKED_COUNTRIES (these may not), as comma-separated
# ISO 3166 codes. It applies to the dashboard and its REST API (/api, except
# the MCP endpoint /api/mcp); peers, SSO login, MCP, Signal and relays stay
# reachable from everywhere.
#
# MCP tools: NETBIRD_MCP_TOOLS is read-only (the list_* and get_* tools), all
# (every tool, including create, update and delete), or a comma-separated
# list such as list_peers,get_peer.
#
# Agent Network: NETBIRD_AGENT_NETWORK is off (default), on (the regular
# dashboard plus an Agent Network menu, marked Beta), or only (the dashboard
# shows Agent Network alone; networks, DNS, the reverse proxy and activity are
# hidden). It is a dashboard setting (dashboard.env); the reverse proxy already
# serves private services, which Agent Network routes through.
#
# Server settings read from the environment (MCP, API rate limiting, activity
# log and others) are in server.env; config.yaml holds the rest.

set -euo pipefail

IMAGE_TAG="@@IMAGE_TAG@@"
# The MCP tools that only read, from this release's catalog.
MCP_READ_TOOLS="@@MCP_READ_TOOLS@@"
NAMESPACE="@@DOCKERHUB_NAMESPACE@@"
RELEASE_URL="https://github.com/@@GITHUB_OWNER@@/netbird/releases/download/v${IMAGE_TAG}"
SERVER_IMAGE="${SERVER_IMAGE:-${NAMESPACE}/netbird-server:${IMAGE_TAG}}"
PROXY_IMAGE="${PROXY_IMAGE:-${NAMESPACE}/netbird-reverse-proxy:${IMAGE_TAG}}"
CADDY_IMAGE="${CADDY_IMAGE:-${NAMESPACE}/netbird-caddy:${IMAGE_TAG}}"
CROWDSEC_IMAGE="${CROWDSEC_IMAGE:-${NAMESPACE}/netbird-crowdsec:${IMAGE_TAG}}"
# The dashboard is released separately; this is its newest fork release when
# this server release was built.
DASHBOARD_IMAGE="${DASHBOARD_IMAGE:-${NAMESPACE}/netbird-dashboard:@@DASHBOARD_TAG@@}"
POSTGRES_IMAGE="${POSTGRES_IMAGE:-postgres:18}"

STUN_PORT="${NETBIRD_STUN_PORT:-3478}"
# Docker network for the stack. Caddy gets a fixed address so the server and
# the reverse proxy can trust client IPs forwarded by Caddy, and only by Caddy.
DOCKER_SUBNET="${NETBIRD_DOCKER_SUBNET:-172.30.0.0/24}"

log() {
  printf '\n%s\n' "$*"
}

die() {
  echo "ERROR: $*" >&2
  exit 1
}

check_dependencies() {
  command -v docker >/dev/null 2>&1 || die "Docker is required."
  command -v openssl >/dev/null 2>&1 || die "openssl is required."
  command -v curl >/dev/null 2>&1 || die "curl is required."
  command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required."
  command -v gzip >/dev/null 2>&1 || die "gzip is required."

  if docker compose version >/dev/null 2>&1; then
    DOCKER_COMPOSE="docker compose"
  elif command -v docker-compose >/dev/null 2>&1; then
    DOCKER_COMPOSE="docker-compose"
  else
    die "Docker Compose is required."
  fi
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

# yaml_quote VALUE: a single-quoted YAML scalar, safe for any characters
yaml_quote() {
  printf "'%s'" "${1//\'/\'\'}"
}

# read_yes_no ENV_NAME PROMPT DEFAULT(true|false) -> prints true or false
read_yes_no() {
  local env_name="$1" prompt="$2" default="$3" value hint="y/N"
  [[ "$default" == "true" ]] && hint="Y/n"
  value="$(read_value "$env_name" "$prompt ($hint)" "" optional)"
  case "${value,,}" in
    "") printf '%s' "$default" ;;
    y | yes | true | 1) printf 'true' ;;
    n | no | false | 0) printf 'false' ;;
    *) die "$env_name must be yes or no, got: $value" ;;
  esac
}

resolves() {
  local name="$1"
  if command -v getent >/dev/null 2>&1; then
    getent ahosts "$name" >/dev/null 2>&1
  elif command -v dig >/dev/null 2>&1; then
    [[ -n "$(dig +short "$name" A "$name" AAAA 2>/dev/null)" ]]
  elif command -v nslookup >/dev/null 2>&1; then
    nslookup "$name" >/dev/null 2>&1
  else
    echo "WARNING: getent, dig, and nslookup are unavailable; skipping DNS validation." >&2
    return 0
  fi
}

validate_domain_name() {
  local domain="$1"

  [[ -n "$domain" ]] || die "Domain cannot be empty."
  [[ "$domain" != *"://"* ]] || die "Domain must be a hostname only, for example netbird.example.com."
  [[ "$domain" != */* && "$domain" != *:* ]] || die "Domain must not contain a path or port."
  [[ ${#domain} -le 253 ]] || die "Domain is too long."
  [[ "$domain" == *.* ]] || die "Domain must be a fully-qualified domain name, for example netbird.example.com."
  [[ "$domain" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$ ]] ||
    die "Invalid domain: $domain"
}

validate_domain() {
  validate_domain_name "$1"
  # Let's Encrypt requires the domain to resolve publicly to this server.
  resolves "$1" || die "Domain does not resolve in DNS: $1"
}

# configure_proxy_domain sets PROXY_DOMAIN, the domain whose subdomains the
# reverse proxy publishes services on.
configure_proxy_domain() {
  PROXY_DOMAIN="$(read_value NETBIRD_PROXY_DOMAIN \
    "Reverse proxy domain (services are published on *.<domain>)" "$DOMAIN")"
  PROXY_DOMAIN="${PROXY_DOMAIN#\*.}"
  PROXY_DOMAIN="${PROXY_DOMAIN,,}"
  validate_domain_name "$PROXY_DOMAIN"
  # Caddy passes every *.<proxy domain> connection to the reverse proxy, which
  # would swallow the dashboard if it were one of those names.
  [[ "${DOMAIN,,}" != *".${PROXY_DOMAIN}" || "${DOMAIN,,}" == *.*".${PROXY_DOMAIN}" ]] ||
    die "The reverse proxy domain cannot be ${PROXY_DOMAIN}: *.${PROXY_DOMAIN} would include the dashboard (${DOMAIN})."
  resolves "nb-wildcard-check.${PROXY_DOMAIN}" ||
    die "The reverse proxy needs a wildcard DNS record: *.${PROXY_DOMAIN} must point to this server."
}

# configure_email sets the SMTP_* values for notification emails; SMTP_HOST
# stays empty when email is not wanted.
configure_email() {
  SMTP_HOST=""
  ENABLE_EMAIL="$(read_yes_no NETBIRD_ENABLE_EMAIL "Send notification emails through an SMTP server?" false)"
  if [[ "$ENABLE_EMAIL" != "true" ]]; then
    [[ -z "${NETBIRD_SMTP_HOST:-}" ]] || die "NETBIRD_SMTP_HOST requires NETBIRD_ENABLE_EMAIL=true."
    return
  fi

  SMTP_HOST="$(read_value NETBIRD_SMTP_HOST "SMTP server (for example smtp.example.com)")"
  [[ "$SMTP_HOST" =~ ^[A-Za-z0-9.-]+$ ]] || die "NETBIRD_SMTP_HOST must be a hostname or IP address, got: $SMTP_HOST"

  SMTP_SECURITY="$(read_value NETBIRD_SMTP_SECURITY "SMTP security: starttls, tls or none" starttls)"
  SMTP_SECURITY="${SMTP_SECURITY,,}"
  local default_port=587
  case "$SMTP_SECURITY" in
    starttls | none) ;;
    tls) default_port=465 ;;
    *) die "NETBIRD_SMTP_SECURITY must be starttls, tls or none, got: $SMTP_SECURITY" ;;
  esac

  SMTP_PORT="$(read_value NETBIRD_SMTP_PORT "SMTP port" "$default_port")"
  [[ "$SMTP_PORT" =~ ^[0-9]+$ ]] && ((SMTP_PORT > 0 && SMTP_PORT < 65536)) ||
    die "NETBIRD_SMTP_PORT must be a port number, got: $SMTP_PORT"

  SMTP_USERNAME="$(read_value NETBIRD_SMTP_USERNAME "SMTP username (leave empty for none)" "" optional)"
  SMTP_PASSWORD=""
  if [[ -n "$SMTP_USERNAME" ]]; then
    [[ "$SMTP_SECURITY" != "none" ]] || die "SMTP credentials need TLS: use starttls or tls."
    SMTP_PASSWORD="$(read_secret NETBIRD_SMTP_PASSWORD "SMTP password")"
  fi

  SMTP_FROM="$(read_value NETBIRD_SMTP_FROM "Sender address" "NetBird <netbird@${DOMAIN}>")"
  [[ "$SMTP_FROM" == *@* ]] || die "NETBIRD_SMTP_FROM must be an email address, got: $SMTP_FROM"
}

# render_notifications_yaml prints the notifications block of config.yaml.
render_notifications_yaml() {
  if [[ -z "$SMTP_HOST" ]]; then
    cat <<EOF

  # Notification emails (Settings > Notifications) need an SMTP server:
  # notifications:
  #   smtp:
  #     host: "smtp.example.com"
  #     port: 587
  #     username: "netbird"
  #     password: "..."              # or NB_SMTP_PASSWORD in server.env
  #     from: "NetBird <netbird@example.com>"
  #     security: "starttls"         # starttls, tls (port 465) or none
EOF
    return
  fi
  cat <<EOF

  # SMTP server for notification emails (Settings > Notifications).
  notifications:
    smtp:
      host: $(yaml_quote "$SMTP_HOST")
      port: ${SMTP_PORT}
      username: $(yaml_quote "$SMTP_USERNAME")
      password: $(yaml_quote "$SMTP_PASSWORD")
      from: $(yaml_quote "$SMTP_FROM")
      security: $(yaml_quote "$SMTP_SECURITY")
EOF
}

# normalize_countries "us, ca" -> "US CA"; dies on anything but 2-letter codes
normalize_countries() {
  local raw="${1^^}" code out=()
  raw="${raw//,/ }"
  for code in $raw; do
    [[ "$code" =~ ^[A-Z]{2}$ ]] || die "Invalid country code: $code (use ISO 3166 codes such as US, DE)"
    out+=("$code")
  done
  printf '%s' "${out[*]}"
}

# configure_postgres sets LOCAL_POSTGRES (PostgreSQL runs in the stack) and
# POSTGRES_DSN (an external server's connection string).
configure_postgres() {
  LOCAL_POSTGRES=false
  POSTGRES_DSN=""
  if [[ "$ENABLE_POSTGRES" != "true" ]]; then
    [[ -z "${NETBIRD_POSTGRES_DSN:-}" ]] || die "NETBIRD_POSTGRES_DSN requires NETBIRD_ENABLE_POSTGRES=true."
    return
  fi
  local external=false
  if [[ -n "${NETBIRD_POSTGRES_DSN:-}" ]]; then
    external=true
  else
    external="$(read_yes_no NETBIRD_EXTERNAL_POSTGRES \
      "Use an external PostgreSQL server (for example RDS) instead of running it in Docker Compose?" false)"
  fi
  if [[ "$external" != "true" ]]; then
    LOCAL_POSTGRES=true
    return
  fi
  if [[ -n "${NETBIRD_POSTGRES_DSN:-}" ]]; then
    POSTGRES_DSN="$NETBIRD_POSTGRES_DSN"
    [[ "$POSTGRES_DSN" != *$'\n'* ]] || die "The PostgreSQL connection string must be on one line."
  else
    read_postgres_dsn
  fi
  check_postgres_dsn
}

# dsn_quote VALUE: a single-quoted libpq connection value
dsn_quote() {
  local v="${1//\\/\\\\}"
  printf "'%s'" "${v//\'/\\\'}"
}

# read_postgres_dsn asks for the external server's details one by one and sets
# POSTGRES_DSN from them.
read_postgres_dsn() {
  local host port dbname user password sslmode
  host="$(read_value NETBIRD_POSTGRES_HOST "PostgreSQL host (for example db.example.com)")"
  [[ -n "$host" && "$host" != *[[:space:]]* ]] || die "PostgreSQL host must be a hostname or IP address."
  port="$(read_value NETBIRD_POSTGRES_PORT "PostgreSQL port" 5432)"
  [[ "$port" =~ ^[0-9]+$ ]] && ((port >= 1 && port <= 65535)) || die "PostgreSQL port must be 1-65535, got: $port"
  dbname="$(read_value NETBIRD_POSTGRES_DB "Database name" netbird)"
  user="$(read_value NETBIRD_POSTGRES_USER "Database user" netbird)"
  password="$(read_secret NETBIRD_POSTGRES_PASSWORD "Database password")"
  [[ -n "$password" ]] || die "A database password is required."
  sslmode="$(read_value NETBIRD_POSTGRES_SSLMODE "SSL mode (disable, require, verify-ca, verify-full)" require)"
  case "$sslmode" in
    disable | allow | prefer | require | verify-ca | verify-full) ;;
    *) die "Unknown SSL mode: $sslmode" ;;
  esac
  for v in "$dbname" "$user" "$password"; do
    [[ "$v" != *[$'\n\r']* ]] || die "Database details must be on one line."
  done
  POSTGRES_DSN="host=$(dsn_quote "$host") port=${port} dbname=$(dsn_quote "$dbname") user=$(dsn_quote "$user") password=$(dsn_quote "$password") sslmode=${sslmode}"
}

# check_postgres_dsn logs in with the connection string, so a typo or a closed
# firewall shows up now rather than as a server that never starts.
check_postgres_dsn() {
  log "Checking the connection to PostgreSQL..."
  local err
  # The DSN holds a password: passed in the environment, not on the command line.
  if ! err="$(NB_DSN="$POSTGRES_DSN" docker run --rm --network host -e NB_DSN "$POSTGRES_IMAGE" \
    sh -c 'psql "$NB_DSN" -tAc "select 1"' 2>&1 >/dev/null)"; then
    echo "$err" >&2
    die "Could not connect to PostgreSQL. Check the connection string, and that this server may reach the database (firewall or security group)."
  fi
  echo "PostgreSQL is reachable."
}

configure() {
  DOMAIN="$(read_value NETBIRD_DOMAIN "NetBird domain (for example netbird.example.com)")"
  validate_domain "$DOMAIN"

  ENABLE_POSTGRES="$(read_yes_no NETBIRD_ENABLE_POSTGRES "Use PostgreSQL instead of SQLite?" true)"
  configure_postgres
  ENABLE_PROXY="$(read_yes_no NETBIRD_ENABLE_PROXY "Enable the reverse proxy?" true)"
  PROXY_DOMAIN=""
  [[ "$ENABLE_PROXY" == "true" ]] && configure_proxy_domain
  AGENT_NETWORK=off
  if [[ "$ENABLE_PROXY" == "true" ]]; then
    AGENT_NETWORK="$(read_value NETBIRD_AGENT_NETWORK \
      "Agent Network in the dashboard: off, on (alongside the regular pages), or only" off)"
  elif [[ -n "${NETBIRD_AGENT_NETWORK:-}" ]]; then
    AGENT_NETWORK="$NETBIRD_AGENT_NETWORK"
  fi
  case "${AGENT_NETWORK,,}" in
    off | n | no | false | 0) AGENT_NETWORK=off ;;
    on | enabled | y | yes | true | 1) AGENT_NETWORK=on ;;
    only) AGENT_NETWORK=only ;;
    *) die "NETBIRD_AGENT_NETWORK must be off, on or only, got: ${AGENT_NETWORK}" ;;
  esac
  [[ "$AGENT_NETWORK" == "off" || "$ENABLE_PROXY" == "true" ]] ||
    die "Agent Network requires the reverse proxy (NETBIRD_ENABLE_PROXY=true)."

  ENABLE_CROWDSEC="$(read_yes_no NETBIRD_ENABLE_CROWDSEC "Enable CrowdSec protection?" true)"

  ALLOWED_COUNTRIES=""
  BLOCKED_COUNTRIES=""
  if [[ "$ENABLE_CROWDSEC" == "true" ]]; then
    ALLOWED_COUNTRIES="$(normalize_countries "$(read_value NETBIRD_ALLOWED_COUNTRIES \
      "Only allow the dashboard and API from these countries, e.g. US,CA (leave empty for all)" "" optional)")"
    if [[ -z "$ALLOWED_COUNTRIES" ]]; then
      BLOCKED_COUNTRIES="$(normalize_countries "$(read_value NETBIRD_BLOCKED_COUNTRIES \
        "Block the dashboard and API from these countries, e.g. CN,RU (leave empty for none)" "" optional)")"
    elif [[ -n "${NETBIRD_BLOCKED_COUNTRIES:-}" ]]; then
      die "Set NETBIRD_ALLOWED_COUNTRIES or NETBIRD_BLOCKED_COUNTRIES, not both."
    fi
  elif [[ -n "${NETBIRD_ALLOWED_COUNTRIES:-}${NETBIRD_BLOCKED_COUNTRIES:-}" ]]; then
    die "Country filtering requires CrowdSec (NETBIRD_ENABLE_CROWDSEC=true)."
  fi

  # Not asked: on unless NETBIRD_ENABLE_CLOUD_FEDERATION says otherwise.
  case "${NETBIRD_ENABLE_CLOUD_FEDERATION:-true}" in
    y | yes | true | 1) ENABLE_CLOUD_FEDERATION=true ;;
    n | no | false | 0) ENABLE_CLOUD_FEDERATION=false ;;
    *) die "NETBIRD_ENABLE_CLOUD_FEDERATION must be true or false, got: ${NETBIRD_ENABLE_CLOUD_FEDERATION}" ;;
  esac

  configure_email

  ENABLE_MCP="$(read_yes_no NETBIRD_ENABLE_MCP \
    "Enable the MCP endpoint for AI assistants at https://${DOMAIN}/api/mcp?" false)"
  MCP_TOOLS=""
  MCP_TOOLS_LABEL=""
  if [[ "$ENABLE_MCP" == "true" ]]; then
    local tools
    tools="$(read_value NETBIRD_MCP_TOOLS \
      "MCP tools: read-only, all, or a comma-separated list" read-only)"
    tools="${tools// /}"
    case "${tools,,}" in
      read-only | readonly)
        MCP_TOOLS="$MCP_READ_TOOLS"
        MCP_TOOLS_LABEL="read-only tools"
        ;;
      all)
        MCP_TOOLS_LABEL="all tools, including create, update and delete"
        ;;
      *)
        [[ "$tools" =~ ^[a-z_]+(,[a-z_]+)*$ ]] ||
          die "NETBIRD_MCP_TOOLS must be read-only, all, or tool names such as list_peers,get_peer."
        MCP_TOOLS="$tools"
        MCP_TOOLS_LABEL="${tools//,/, }"
        ;;
    esac
  elif [[ -n "${NETBIRD_MCP_TOOLS:-}" ]]; then
    die "NETBIRD_MCP_TOOLS requires the MCP endpoint (NETBIRD_ENABLE_MCP=true)."
  fi

  [[ "$DOCKER_SUBNET" =~ ^([0-9]+\.[0-9]+\.[0-9]+)\.0/24$ ]] ||
    die "NETBIRD_DOCKER_SUBNET must be a /24 network such as 172.30.0.0/24."
  CADDY_IP="${BASH_REMATCH[1]}.10"

  # Secrets for this installation.
  AUTH_SECRET="$(openssl rand -base64 32 | tr -d '=')"
  STORE_ENCRYPTION_KEY="$(openssl rand -base64 32)"
  SESSION_COOKIE_KEY="$(openssl rand -base64 32)"
  POSTGRES_PASSWORD="$(openssl rand -hex 24)"
}

check_existing() {
  local f found=()
  for f in docker-compose.yml docker-compose.yaml config.yaml Caddyfile server.env dashboard.env proxy.env \
    caddy.env postgres.env country-policy.yaml wasm; do
    [[ -e "$f" ]] && found+=("$f")
  done
  if [[ ${#found[@]} -gt 0 ]]; then
    echo "NetBird configuration files already exist in the current directory:" >&2
    printf '  %s\n' "${found[@]}" >&2
    echo "" >&2
    echo "Move or remove them, or run this installer in an empty directory." >&2
    exit 1
  fi
}

# Downloads this release's WebAssembly client into ./wasm and checks it against
# the release's checksums. Sets WASM_FILE (served by Caddy) and WASM_URL (given
# to the dashboard); both stay empty if the dashboard should use its default.
download_wasm() {
  WASM_FILE=""
  WASM_URL="${NETBIRD_WASM_PATH:-}"
  if [[ -n "$WASM_URL" ]]; then
    log "Browser client: using ${WASM_URL}"
    return
  fi

  local name="netbird_${IMAGE_TAG}.wasm" sums expected actual
  log "Downloading the browser client (${name})..."
  mkdir -p wasm
  chmod 755 wasm
  if ! curl -fsSL --retry 3 -o "wasm/${name}.part" "${RELEASE_URL}/${name}" ||
    ! sums="$(curl -fsSL --retry 3 "${RELEASE_URL}/netbird_${IMAGE_TAG}_checksums.txt")"; then
    rm -f "wasm/${name}.part"
    rmdir wasm
    echo "WARNING: could not download the browser client; the dashboard will use its built-in default." >&2
    return
  fi
  expected="$(awk -v f="$name" '$2 == f { print $1 }' <<<"$sums")"
  actual="$(sha256sum "wasm/${name}.part" | awk '{ print $1 }')"
  if [[ -z "$expected" || "$expected" != "$actual" ]]; then
    rm -f "wasm/${name}.part"
    die "The browser client ${name} does not match the release's checksum."
  fi
  mv "wasm/${name}.part" "wasm/${name}"
  # Served precompressed: about a quarter of the size, without Caddy
  # compressing 60 MB on every download.
  gzip -kf "wasm/${name}"
  chmod 644 "wasm/${name}" "wasm/${name}.gz"
  WASM_FILE="$name"
  WASM_URL="https://${DOMAIN}/wasm/${name}"
}

render_config_yaml() {
  local store
  if [[ "$ENABLE_POSTGRES" == "true" ]]; then
    local dsn
    if [[ "$LOCAL_POSTGRES" == "true" ]]; then
      dsn="$(yaml_quote "host=postgres user=netbird password=${POSTGRES_PASSWORD} dbname=netbird port=5432 sslmode=disable")"
    else
      dsn="$(yaml_quote "$POSTGRES_DSN")"
    fi
    store="  store:
    engine: \"postgres\"
    dsn: ${dsn}
    encryptionKey: \"${STORE_ENCRYPTION_KEY}\"
  activityStore:
    engine: \"postgres\"
    dsn: ${dsn}
  authStore:
    engine: \"postgres\"
    dsn: ${dsn}"
  else
    store="  store:
    engine: \"sqlite\"
    encryptionKey: \"${STORE_ENCRYPTION_KEY}\""
  fi

  cat <<EOF
# NetBird server configuration (generated by install-server.sh)

server:
  listenAddress: ":80"
  exposedAddress: "https://${DOMAIN}:443"
  stunPorts:
    - ${STUN_PORT}
  metricsPort: 9090
  healthcheckAddress: ":9000"
  logLevel: "info"
  logFile: "console"
  dataDir: "/var/lib/netbird"

  # Relay authentication secret. External relays must use the same secret.
  authSecret: "${AUTH_SECRET}"

  auth:
    issuer: "https://${DOMAIN}/oauth2"
    signKeyRefreshEnabled: true
    sessionCookieEncryptionKey: "${SESSION_COOKIE_KEY}"
    dashboardRedirectURIs:
      - "https://${DOMAIN}/nb-auth"
      - "https://${DOMAIN}/nb-silent-auth"
    cliRedirectURIs:
      - "http://localhost:53000/"

  reverseProxy:
    # Only Caddy may forward client IPs.
    trustedHTTPProxies:
      - "${CADDY_IP}/32"

  # OIDC issuer for cloud federation (Cloud Access): AWS, GCP and Azure trust
  # this issuer and exchange its tokens for short-lived credentials. The
  # issuer must end in /federation, where Caddy forwards to the server.
  cloudFederation:
    enabled: ${ENABLE_CLOUD_FEDERATION}
    issuer: "https://${DOMAIN}/federation"
$(render_notifications_yaml)

  # Keep the encryption key safe: without it the stored data cannot be read.
${store}
EOF
}

render_dashboard_env() {
  cat <<EOF
# NetBird dashboard
NETBIRD_MGMT_API_ENDPOINT=https://${DOMAIN}
NETBIRD_MGMT_GRPC_API_ENDPOINT=https://${DOMAIN}
# Embedded identity provider
AUTH_AUDIENCE=netbird-dashboard
AUTH_CLIENT_ID=netbird-dashboard
AUTH_CLIENT_SECRET=
AUTH_AUTHORITY=https://${DOMAIN}/oauth2
USE_AUTH0=false
AUTH_SUPPORTED_SCOPES=openid profile email groups
AUTH_REDIRECT_URI=/nb-auth
AUTH_SILENT_REDIRECT_URI=/nb-silent-auth
# TLS is terminated by Caddy
NGINX_SSL_PORT=443
LETSENCRYPT_DOMAIN=none
EOF
  case "$AGENT_NETWORK" in
    on)
      cat <<EOF
# Agent Network: the regular dashboard plus the Agent Network menu (Beta)
NETBIRD_AGENT_NETWORK_ENABLED=true
EOF
      ;;
    only)
      cat <<EOF
# Agent Network only: the regular pages (networks, DNS, reverse proxy,
# activity) are hidden
NETBIRD_AGENT_NETWORK_ONLY=true
EOF
      ;;
  esac
  if [[ -n "$WASM_URL" ]]; then
    cat <<EOF
# Browser client (WebAssembly) for browser SSH and RDP
NETBIRD_WASM_PATH=${WASM_URL}
EOF
  fi
}

render_server_env() {
  local mcp_tools_line="NB_MCP_TOOLS=${MCP_TOOLS}"
  [[ "$ENABLE_MCP" == "true" && -z "$MCP_TOOLS" ]] &&
    mcp_tools_line="# Empty exposes every tool, including create, update and delete.
NB_MCP_TOOLS="
  [[ "$ENABLE_MCP" != "true" ]] && mcp_tools_line="# NB_MCP_TOOLS=${MCP_READ_TOOLS}"

  local proxy_ports=""
  [[ "$ENABLE_PROXY" == "true" ]] && proxy_ports="

# Port range the reverse proxy assigns to TCP/UDP services
# (defaults 10000 and 49151)
# NB_PROXY_PORT_MIN=10000
# NB_PROXY_PORT_MAX=49151"

  cat <<EOF
# Environment of the NetBird server container; config.yaml holds the rest.
# After editing: ${DOCKER_COMPOSE} up -d server

# MCP endpoint at https://${DOMAIN}/api/mcp, for AI assistants. Users sign in
# through the dashboard login (OAuth) or send a personal access token, and the
# tools act with that user's permissions.
NB_MCP_ENABLED=${ENABLE_MCP}
# Comma-separated allowlist of tools; an unknown name stops the server.
${mcp_tools_line}
# Secret of at least 32 bytes that seals MCP sign-ins. By default the store
# encryption key is used; changing this signs every MCP client out.
# NB_MCP_OAUTH_KEY=

# Rate limiting of API calls made with personal access tokens (and MCP),
# per token: requests per minute and burst. Caddy is the trusted proxy.
# NB_API_RATE_LIMITING_ENABLED=true
# NB_API_RATE_LIMITING_RPM=6
# NB_API_RATE_LIMITING_BURST=500
# NB_API_RATE_LIMITING_TRUSTED_PROXIES=${CADDY_IP}

# Activity log in the dashboard (default true)
# NB_EVENT_ACTIVITY_LOG_ENABLED=false

# Peer geolocation, used by country posture checks (default enabled)
# NB_DISABLE_GEOLOCATION=true

# Temporarily refuse a peer key that keeps reconnecting with different system
# details (one key copied to several machines), and log the refusals
# NB_BLOCK_SAME_PEERS=true
# NB_LOG_BLOCKED_PEERS=true

# Peers syncing at the same time (default 1000)
# NB_MAX_CONCURRENT_SYNCS=1000

# Days traffic events are kept (default 30)
# NB_TRAFFIC_EVENTS_RETENTION_DAYS=30

# Days SSH session recordings are kept (default 30)
# NB_SSH_RECORDING_RETENTION_DAYS=30

# Timeout of calls to the identity provider (default 10s)
# NB_IDP_TIMEOUT=10s${proxy_ports}
EOF
}

render_proxy_env() {
  cat <<EOF
# NetBird reverse proxy
NB_PROXY_LOG_LEVEL=info
# Reach management over the internal Docker network
NB_PROXY_MANAGEMENT_ADDRESS=http://server:80
NB_PROXY_ALLOW_INSECURE=true
NB_PROXY_DOMAIN=${PROXY_DOMAIN}
NB_PROXY_ADDRESS=:8443
NB_PROXY_TOKEN=${PROXY_TOKEN}
NB_PROXY_CERTIFICATE_DIRECTORY=/certs
NB_PROXY_ACME_CERTIFICATES=true
NB_PROXY_ACME_CHALLENGE_TYPE=tls-alpn-01
NB_PROXY_FORWARDED_PROTO=https
# Caddy passes connections through with the PROXY protocol; trust only Caddy.
NB_PROXY_PROXY_PROTOCOL=true
NB_PROXY_TRUSTED_PROXIES=${CADDY_IP}
# Private services (NetBird-Only authentication): reachable only from NetBird
# peers, on :80 and :443 inside each account's WireGuard tunnel. Public
# services are unaffected.
NB_PROXY_PRIVATE=true
EOF
  if [[ "$ENABLE_CROWDSEC" == "true" ]]; then
    cat <<EOF
NB_PROXY_CROWDSEC_API_URL=http://crowdsec:8080
NB_PROXY_CROWDSEC_API_KEY=${PROXY_CROWDSEC_KEY}
EOF
  fi
}

render_caddyfile() {
  local global_extra="" site_log="" site_crowdsec="" dashboard_appsec="" api_appsec="" listener_wrappers=""
  local wasm_routes=""

  if [[ -n "$WASM_FILE" ]]; then
    wasm_routes="
	# Browser client (WebAssembly) from this release. Its file name holds the
	# version, so browsers may cache it for good.
	handle /wasm/* {
		root * /srv
		header Cache-Control \"public, max-age=31536000, immutable\"
		file_server {
			precompressed gzip
		}
	}
"
  fi

  if [[ "$ENABLE_CROWDSEC" == "true" ]]; then
    global_extra+="
	crowdsec {
		api_url http://crowdsec:8080
		api_key {\$CADDY_CROWDSEC_API_KEY}
		ticker_interval 15s
		appsec_url http://crowdsec:7422
	}
	# Access log read by CrowdSec
	log {
		output file /var/log/caddy/access.log {
			roll_size 50MiB
			roll_keep 5
		}
		format json
	}"
    site_log="
	log"
    site_crowdsec="
		crowdsec"
    # Country filtering and AppSec rules apply to the dashboard and its REST
    # API. Peers (gRPC, relay, SSO under /oauth2) and MCP stay reachable from
    # anywhere.
    dashboard_appsec="
			appsec"
    api_appsec="
			appsec"
  fi

  if [[ "$ENABLE_PROXY" == "true" ]]; then
    listener_wrappers="
		# Services published by the reverse proxy: pass TLS through untouched.
		listener_wrappers {
			layer4 {
				@passthrough tls sni *.${PROXY_DOMAIN}
				route @passthrough {
					proxy proxy:8443 {
						proxy_protocol v2
					}
				}
			}
			tls
		}"
  fi

  cat <<EOF
# Caddy configuration for NetBird (generated by install-server.sh)
{
	admin off${global_extra}
	servers {${listener_wrappers}
		protocols h1 h2c h2 h3
		# gRPC and relay connections are long-lived streams.
		timeouts {
			read_body 0
			read_header 0
			write 0
			idle 0
		}
	}
}

(security_headers) {
	header {
		Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
		X-Content-Type-Options "nosniff"
		X-Frame-Options "DENY"
		Referrer-Policy "strict-origin-when-cross-origin"
		Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=()"
		Cross-Origin-Opener-Policy "same-origin"
		Cross-Origin-Resource-Policy "same-origin"
		-Server
		-X-Powered-By
		-Via
		defer
	}
}

(ratelimit) {
	rate_limit {
		zone dynamic {
			key {remote_host}
			events 1000
			window 1m
		}
	}
}

(netbird_routes) {
	# gRPC: Signal, management and the reverse proxy's management connection
	@grpc header Content-Type application/grpc*
	handle @grpc {
		reverse_proxy h2c://server:80 {
			flush_interval -1
		}
	}

	# Relay, WebSocket proxy and the embedded identity provider
	@backend path /relay* /ws-proxy/* /oauth2/* /federation/*
	# MCP discovery documents, which clients look for at the root first
	@mcp path /.well-known/oauth-protected-resource/api/mcp /.well-known/oauth-authorization-server/api/mcp/auth /.well-known/openid-configuration/api/mcp/auth
	# MCP endpoint and its OAuth flow: not country filtered
	@mcp_api path /api/mcp /api/mcp/*
	# REST API used by the dashboard: filtered like the dashboard
	@api path /api/*
	# Named-matcher handles run in this order; only the first match runs.
	handle @mcp {
		reverse_proxy server:80
	}
	handle @mcp_api {
		reverse_proxy server:80 {
			flush_interval -1
		}
	}
	handle @api {
		route {${api_appsec}
			reverse_proxy server:80 {
				flush_interval -1
			}
		}
	}
	handle @backend {
		reverse_proxy server:80 {
			flush_interval -1
		}
	}

${wasm_routes}	# Dashboard. handle sorts its directives again; the inner route keeps
	# appsec first.
	handle {
		route {${dashboard_appsec}
			import security_headers
			import ratelimit
			reverse_proxy dashboard:80
		}
	}
}

${DOMAIN} {
	encode zstd gzip${site_log}
	# route keeps the handlers in this order; plugin handlers such as
	# rate_limit and appsec have no default position outside it.
	route {${site_crowdsec}
		import netbird_routes
	}
}
EOF
}

render_country_policy() {
  local list="" code
  for code in ${ALLOWED_COUNTRIES:-$BLOCKED_COUNTRIES}; do
    list+="${list:+, }\"${code}\""
  done

  # Private addresses (Docker networks, LAN) are never filtered.
  local private='IpInRange(req.RemoteAddr, "10.0.0.0/8") || IpInRange(req.RemoteAddr, "172.16.0.0/12") || IpInRange(req.RemoteAddr, "192.168.0.0/16") || IpInRange(req.RemoteAddr, "127.0.0.0/8")'

  echo "# Country filter for the NetBird dashboard and REST API (generated by install-server.sh)"
  echo "name: netbird/country-policy"
  if [[ -n "$ALLOWED_COUNTRIES" ]]; then
    cat <<EOF
# Only these countries may use the dashboard and API.
pre_eval:
  - filter: IsInBand == true && !(${private}) && GeoIPEnrich(req.RemoteAddr)?.Country.IsoCode not in [${list}]
    apply:
      - DropRequest("Country not allowed")
EOF
  elif [[ -n "$BLOCKED_COUNTRIES" ]]; then
    cat <<EOF
# These countries may not use the dashboard or API.
pre_eval:
  - filter: IsInBand == true && !(${private}) && GeoIPEnrich(req.RemoteAddr)?.Country.IsoCode in [${list}]
    apply:
      - DropRequest("Country blocked")
EOF
  else
    echo "# No country filtering. Rerun the installer or edit this file to add it."
  fi
}

render_compose() {
  local postgres_service="" postgres_depends="" crowdsec_service="" proxy_service="" volumes=""
  local caddy_wasm=""

  [[ -n "$WASM_FILE" ]] && caddy_wasm="
      - ./wasm:/srv/wasm:ro"

  if [[ "$LOCAL_POSTGRES" == "true" ]]; then
    postgres_service="
  postgres:
    image: ${POSTGRES_IMAGE}
    container_name: netbird-postgres
    <<: *default
    env_file:
      - ./postgres.env
    healthcheck:
      test: [\"CMD-SHELL\", \"pg_isready -U \$\$POSTGRES_USER -d \$\$POSTGRES_DB\"]
      interval: 5s
      timeout: 5s
      retries: 10
    volumes:
      - netbird-postgres:/var/lib/postgresql
"
    postgres_depends="
    depends_on:
      postgres:
        condition: service_healthy"
    volumes+="
  netbird-postgres:
    name: netbird-postgres"
  fi

  if [[ "$ENABLE_CROWDSEC" == "true" ]]; then
    crowdsec_service="
  crowdsec:
    image: ${CROWDSEC_IMAGE}
    container_name: netbird-crowdsec
    <<: *default
    healthcheck:
      test: [\"CMD\", \"cscli\", \"lapi\", \"status\"]
      interval: 5s
      timeout: 5s
      retries: 20
      start_period: 30s
    volumes:
      - netbird-crowdsec:/etc/crowdsec
      - netbird-crowdsec-data:/var/lib/crowdsec/data
      - netbird-caddy-log:/var/log/caddy:ro
      - ./country-policy.yaml:/etc/crowdsec/appsec-configs/country-policy.yaml:ro
"
    volumes+="
  netbird-crowdsec:
    name: netbird-crowdsec
  netbird-crowdsec-data:
    name: netbird-crowdsec-data"
  fi

  if [[ "$ENABLE_PROXY" == "true" ]]; then
    proxy_service="
  proxy:
    image: ${PROXY_IMAGE}
    container_name: netbird-proxy
    <<: *default
    ports:
      - '51820:51820/udp'
    env_file:
      - ./proxy.env
    volumes:
      - netbird-proxy:/certs
    depends_on:
      server:
        condition: service_healthy
"
    volumes+="
  netbird-proxy:
    name: netbird-proxy"
  fi

  cat <<EOF
# NetBird server stack (generated by install-server.sh)

x-default: &default
  restart: unless-stopped
  networks:
    - netbird
  logging:
    driver: "json-file"
    options:
      max-size: "50m"
      max-file: "5"

services:
${postgres_service}
  server:
    image: ${SERVER_IMAGE}
    container_name: netbird-server
    <<: *default
    command: ["--config", "/etc/netbird/config.yaml"]
    env_file:
      - ./server.env
    ports:
      - '${STUN_PORT}:${STUN_PORT}/udp'
    healthcheck:
      test: ["CMD-SHELL", "bash -c 'cat /dev/null > /dev/tcp/localhost/9000' || exit 1"]
      interval: 5s
      timeout: 5s
      retries: 10
      start_period: 10s
    volumes:
      - netbird-server:/var/lib/netbird
      - ./config.yaml:/etc/netbird/config.yaml:ro${postgres_depends}

  dashboard:
    image: ${DASHBOARD_IMAGE}
    container_name: netbird-dashboard
    <<: *default
    env_file:
      - ./dashboard.env
${crowdsec_service}${proxy_service}
  caddy:
    image: ${CADDY_IMAGE}
    container_name: netbird-caddy
    restart: unless-stopped
    networks:
      netbird:
        ipv4_address: ${CADDY_IP}
    logging:
      driver: "json-file"
      options:
        max-size: "50m"
        max-file: "5"
    env_file:
      - ./caddy.env
    ports:
      - '80:80'
      - '443:443'
      - '443:443/udp'
    volumes:
      - netbird-caddy:/data
      - netbird-caddy-log:/var/log/caddy
      - ./Caddyfile:/etc/caddy/Caddyfile:ro${caddy_wasm}
    depends_on:
      server:
        condition: service_healthy
      dashboard:
        condition: service_started

volumes:
  netbird-server:
    name: netbird-server
  netbird-caddy:
    name: netbird-caddy
  netbird-caddy-log:
    name: netbird-caddy-log${volumes}

networks:
  netbird:
    name: netbird
    ipam:
      config:
        - subnet: ${DOCKER_SUBNET}
EOF
}

render_files() {
  log "Generating configuration files..."
  umask 077

  render_config_yaml > config.yaml
  render_server_env > server.env
  render_dashboard_env > dashboard.env
  render_caddyfile > Caddyfile
  render_compose > docker-compose.yml
  : > caddy.env

  if [[ "$LOCAL_POSTGRES" == "true" ]]; then
    cat > postgres.env <<EOF
POSTGRES_DB=netbird
POSTGRES_USER=netbird
POSTGRES_PASSWORD=${POSTGRES_PASSWORD}
EOF
  fi
  if [[ "$ENABLE_CROWDSEC" == "true" ]]; then
    render_country_policy > country-policy.yaml
    chmod 644 country-policy.yaml
  fi
  # Bind-mounted into containers or harmless; config.yaml and the .env files
  # hold secrets and stay readable by the owner only (the server runs as root,
  # and Compose reads the .env files on the host).
  chmod 644 Caddyfile docker-compose.yml
}

wait_until() {
  # wait_until DESCRIPTION TRIES COMMAND...
  local what="$1" tries="$2" i
  shift 2
  for ((i = 1; i <= tries; i++)); do
    "$@" >/dev/null 2>&1 && return 0
    sleep 2
  done
  echo "Timed out waiting for ${what}." >&2
  return 1
}

container_healthy() {
  [[ "$(docker inspect "$1" --format '{{.State.Health.Status}}' 2>/dev/null)" == "healthy" ]]
}

show_logs_and_die() {
  local container
  for container in "$@"; do
    echo "" >&2
    echo "Recent logs of ${container}:" >&2
    docker logs --tail=40 "$container" 2>&1 || true
  done
  die "Installation did not complete. The files are in $(pwd); fix the problem and run: $DOCKER_COMPOSE up -d"
}

start_crowdsec() {
  log "Starting CrowdSec..."
  $DOCKER_COMPOSE up -d crowdsec
  wait_until "CrowdSec" 90 $DOCKER_COMPOSE exec -T crowdsec cscli lapi status ||
    show_logs_and_die netbird-crowdsec

  log "Creating CrowdSec bouncer keys..."
  CADDY_CROWDSEC_KEY="$($DOCKER_COMPOSE exec -T crowdsec cscli bouncers add caddy -o raw | tr -d '\r\n')"
  PROXY_CROWDSEC_KEY="$($DOCKER_COMPOSE exec -T crowdsec cscli bouncers add netbird-proxy -o raw | tr -d '\r\n')"
  [[ -n "$CADDY_CROWDSEC_KEY" && -n "$PROXY_CROWDSEC_KEY" ]] || show_logs_and_die netbird-crowdsec
  echo "CADDY_CROWDSEC_API_KEY=${CADDY_CROWDSEC_KEY}" > caddy.env
}

start_core() {
  log "Starting the NetBird server, dashboard and Caddy..."
  local services=(server dashboard caddy)
  [[ "$LOCAL_POSTGRES" == "true" ]] && services=(postgres "${services[@]}")
  $DOCKER_COMPOSE up -d "${services[@]}"

  wait_until "the NetBird server" 90 container_healthy netbird-server ||
    show_logs_and_die netbird-server
  echo "NetBird server is running."

  log "Waiting for the Let's Encrypt certificate for ${DOMAIN}..."
  wait_until "https://${DOMAIN}" 60 curl --silent --output /dev/null --connect-timeout 5 --max-time 10 \
    "https://${DOMAIN}/" || show_logs_and_die netbird-caddy
  echo "TLS certificate is valid and trusted."
}

start_proxy() {
  log "Creating the reverse proxy access token..."
  PROXY_TOKEN="$($DOCKER_COMPOSE exec -T server /go/bin/netbird-server admin token create \
    --name default-proxy --config /etc/netbird/config.yaml 2>/dev/null | awk '/^Token:/ {print $2}')"
  [[ -n "$PROXY_TOKEN" ]] || show_logs_and_die netbird-server

  render_proxy_env > proxy.env
  log "Starting the reverse proxy..."
  $DOCKER_COMPOSE up -d proxy
  sleep 5
  [[ "$(docker inspect netbird-proxy --format '{{.State.Running}}' 2>/dev/null)" == "true" ]] ||
    show_logs_and_die netbird-proxy
}

show_results() {
  local browser_client="${WASM_URL:-the default built into the dashboard}"
  cat <<EOF

==========================================
NetBird server installation complete
==========================================

Dashboard: https://${DOMAIN}
Open it and follow the onboarding steps to create the first (owner) account.

Open ports:
  80/tcp, 443/tcp, 443/udp   Caddy (HTTPS, HTTP/3, certificate issuance)
  ${STUN_PORT}/udp                   STUN
EOF
  if [[ "$ENABLE_PROXY" == "true" ]]; then
    cat <<EOF
  51820/udp                  reverse proxy (optional, direct peer connections)

Reverse proxy: services are published on *.${PROXY_DOMAIN}. To serve another domain,
add its name to the @passthrough line in the Caddyfile and restart Caddy.
EOF
  fi
  if [[ "$ENABLE_CROWDSEC" == "true" ]]; then
    local countries="no country filtering"
    [[ -n "$ALLOWED_COUNTRIES" ]] && countries="only from ${ALLOWED_COUNTRIES// /, }"
    [[ -n "$BLOCKED_COUNTRIES" ]] && countries="blocked from ${BLOCKED_COUNTRIES// /, }"
    cat <<EOF

CrowdSec: active at Caddy. Dashboard and API access: ${countries}
(edit country-policy.yaml, then: $DOCKER_COMPOSE restart crowdsec).
EOF
    if [[ "$ENABLE_PROXY" == "true" ]]; then
      cat <<EOF
Reverse proxy services: off until you set CrowdSec IP Reputation to Enforce
or Observe in a service's access control settings.
EOF
    fi
  fi
  cat <<EOF

Browser client: ${browser_client}
EOF
  if [[ "$ENABLE_MCP" == "true" ]]; then
    cat <<EOF

MCP: https://${DOMAIN}/api/mcp (${MCP_TOOLS_LABEL}). Add it to an MCP
client as a remote (streamable HTTP) server; it signs in through the dashboard
login. Change the tools in server.env, then: $DOCKER_COMPOSE up -d server
EOF
  fi
  cat <<EOF
EOF
  if [[ "$AGENT_NETWORK" != "off" ]]; then
    local mode="alongside the regular dashboard (Beta)"
    [[ "$AGENT_NETWORK" == "only" ]] && mode="only; the regular dashboard pages are hidden"
    cat <<EOF

Agent Network: ${mode}. Change it in dashboard.env, then:
$DOCKER_COMPOSE up -d dashboard
EOF
  fi
  if [[ -n "$SMTP_HOST" ]]; then
    cat <<EOF

Notification emails: sent through ${SMTP_HOST}:${SMTP_PORT} (${SMTP_SECURITY}). Choose
recipients under Settings > Notifications. SMTP settings are in config.yaml.
EOF
  fi
  if [[ "$ENABLE_CLOUD_FEDERATION" == "true" ]]; then
    cat <<EOF

Cloud federation: issuer https://${DOMAIN}/federation (cloudFederation in
config.yaml). Set up AWS, GCP or Azure under Cloud Access in the dashboard.
EOF
  fi
  cat <<EOF

Other server settings (API rate limiting, activity log, ...) are in server.env.

Files are in $(pwd). Back up config.yaml$([[ "$LOCAL_POSTGRES" == "true" ]] && echo " and postgres.env"): config.yaml holds
the store encryption key, without which the stored data cannot be read.

To add standalone relays or Signal servers, use install-relay.sh and
install-signal.sh from the same release; this server's relay secret is the
authSecret in config.yaml.

==========================================
EOF
}

main() {
  check_dependencies
  check_existing
  configure
  download_wasm
  render_files
  [[ "$ENABLE_CROWDSEC" == "true" ]] && start_crowdsec
  start_core
  if [[ "$ENABLE_PROXY" == "true" ]]; then
    PROXY_CROWDSEC_KEY="${PROXY_CROWDSEC_KEY:-}"
    start_proxy
  fi
  show_results
}

main "$@"
