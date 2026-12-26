#!/usr/bin/env bash
# V2PORTAL one-command installer for Ubuntu/Debian.
# Example:
#   curl -fsSL https://raw.githubusercontent.com/amirnamdar1389/-v2ray-/main/install.sh | sudo bash
# For the arena branch, use refs/heads/arena/979903bc-v2ray in the raw URL
# and set V2PORTAL_REF=arena/979903bc-v2ray.
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive

RED='\033[0;31m'; GREEN='\033[0;32m'; CYAN='\033[0;36m'; YELLOW='\033[1;33m'; NC='\033[0m'
log() { printf '%b\n' "${CYAN}==>${NC} $*"; }
ok() { printf '%b\n' "${GREEN}OK${NC}  $*"; }
warn() { printf '%b\n' "${YELLOW}WARN${NC} $*" >&2; }
die() { printf '%b\n' "${RED}ERROR${NC} $*" >&2; exit 1; }

MODE="install"
for arg in "$@"; do
  case "$arg" in
    --upgrade) MODE="upgrade" ;;
    --status) MODE="status" ;;
    --restart) MODE="restart" ;;
    -h|--help)
      cat <<'EOF'
V2PORTAL installer
  sudo bash install.sh                 Install or reinstall
  sudo bash install.sh --upgrade       Upgrade code, keep SQLite data
  sudo bash install.sh --status        Show service status
  sudo bash install.sh --restart       Restart services

Useful environment variables:
  V2PORTAL_REF=main                   Git branch/tag to install
  V2PORTAL_REPO_URL=https://github.com/amirnamdar1389/-v2ray-.git
  V2PORTAL_DOMAIN=panel.example.com   Optional Nginx reverse proxy domain
  V2PORTAL_PANEL_PORT=9091            Or: random
  V2PORTAL_ADMIN_USER=admin
  V2PORTAL_ADMIN_PASSWORD=...         Optional; generated when omitted
  V2PORTAL_TELEGRAM_TOKEN=...         Optional Bot Father token
  V2PORTAL_TELEGRAM_ADMIN_IDS=123,456 Optional Telegram admin IDs
  V2PORTAL_ENABLE_TLS=1               Optional Let's Encrypt through Certbot
  V2PORTAL_ACME_EMAIL=admin@example.com
  V2PORTAL_SKIP_SERVICES=1            Install files without starting services (testing)
  V2PORTAL_SKIP_XRAY=1                Panel-only installation (testing)
  V2PORTAL_XRAY_VERSION=latest        Or a release tag such as v26.12.22
  V2PORTAL_XRAY_ASSET=Xray-linux-64.zip
  V2PORTAL_XRAY_SHA256=...            Optional archive checksum override
  V2PORTAL_XRAY_REQUIRE_SHA256=1      Fail if no checksum can be verified
EOF
      exit 0 ;;
    *) die "Unknown argument: $arg" ;;
  esac
done

APP_DIR="${V2PORTAL_DIR:-/opt/v2portal}"
DATA_DIR="${V2PORTAL_DATA_DIR:-/var/lib/v2portal}"
CONFIG_DIR="${V2PORTAL_CONFIG_DIR:-/etc/v2portal}"
CONFIG_FILE="$CONFIG_DIR/config.env"
REPO_URL="${V2PORTAL_REPO_URL:-https://github.com/amirnamdar1389/-v2ray-.git}"
REPO_REF="${V2PORTAL_REF:-main}"
[[ "$APP_DIR" == "/" || "$APP_DIR" == "/home/user/-v2ray-" ]] && die "Refusing unsafe application directory: $APP_DIR"

if [[ "$MODE" == "status" ]]; then
  systemctl --no-pager --full status v2portal.service v2portal-xray.service || true
  exit 0
fi
if [[ "$MODE" == "restart" ]]; then
  systemctl restart v2portal.service v2portal-xray.service
  exit 0
fi
if [[ "$EUID" -ne 0 ]]; then
  die "Run as root: curl -fsSL ... | sudo bash"
fi
if [[ ! -r /etc/os-release ]]; then die "Cannot identify this Linux distribution"; fi
# shellcheck disable=SC1091
. /etc/os-release
if [[ "${ID:-}" != "debian" && "${ID:-}" != "ubuntu" && "${ID_LIKE:-}" != *debian* ]]; then
  die "V2PORTAL currently supports Ubuntu and Debian (systemd + apt)."
fi

# Preserve an existing installation's environment on upgrade.
if [[ -f "$CONFIG_FILE" ]]; then
  set -a; # shellcheck disable=SC1090
  . "$CONFIG_FILE"
  set +a
fi

PANEL_PORT="${V2PORTAL_PANEL_PORT:-9091}"
DOMAIN="${V2PORTAL_DOMAIN:-}"
ADMIN_USER="${V2PORTAL_ADMIN_USER:-admin}"
PUBLIC_HOST="${V2PORTAL_PUBLIC_HOST:-$DOMAIN}"
if [[ -z "$PUBLIC_HOST" ]]; then
  PUBLIC_HOST="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
fi
PUBLIC_HOST="${PUBLIC_HOST:-127.0.0.1}"
ENABLE_TLS="${V2PORTAL_ENABLE_TLS:-0}"
SKIP_XRAY="${V2PORTAL_SKIP_XRAY:-0}"
SKIP_SERVICES="${V2PORTAL_SKIP_SERVICES:-0}"

log "V2PORTAL installation ($MODE)"
if [[ "$MODE" == "upgrade" && -f "$CONFIG_FILE" ]]; then
  ok "Existing configuration and SQLite data will be preserved"
fi

log "Installing operating-system dependencies"
apt-get update -y
apt-get install -y --no-install-recommends \
  ca-certificates curl git unzip rsync sqlite3 nginx ufw \
  python3 python3-venv python3-pip

log "Preparing directories and service account"
if ! id v2portal >/dev/null 2>&1; then
  useradd --system --home-dir "$DATA_DIR" --shell /usr/sbin/nologin v2portal
fi
mkdir -p "$APP_DIR" "$DATA_DIR" "$CONFIG_DIR"
if [[ "$SKIP_XRAY" != "1" ]]; then
  log "Installing Xray core"
  install_xray() {
    local version url tmp_dir release_file api_url digest selection
    local -a candidates requested
    case "$(uname -m)" in
      x86_64|amd64) candidates=("Xray-linux-64.zip") ;;
      aarch64|arm64) candidates=("Xray-linux-arm64-v8a.zip" "Xray-linux-arm64.zip") ;;
      armv7l) candidates=("Xray-linux-arm32-v7a.zip" "Xray-linux-arm32.zip") ;;
      armv6l) candidates=("Xray-linux-arm32-v6.zip" "Xray-linux-arm32.zip") ;;
      armv5l) candidates=("Xray-linux-arm32-v5.zip" "Xray-linux-arm32.zip") ;;
      i386|i686) candidates=("Xray-linux-32.zip" "Xray-linux-386.zip") ;;
      *) die "Unsupported CPU architecture: $(uname -m)" ;;
    esac
    if [[ -x /usr/local/bin/xray && "${V2PORTAL_XRAY_FORCE_UPDATE:-0}" != "1" ]]; then
      ok "Xray is already installed"
      return
    fi
    version="${V2PORTAL_XRAY_VERSION:-latest}"
    asset="${V2PORTAL_XRAY_ASSET:-${candidates[0]}}"
    requested=("$asset" "${candidates[@]}")
    url=""
    if [[ "$version" == "latest" ]]; then
      api_url="https://api.github.com/repos/XTLS/Xray-core/releases/latest"
    else
      [[ "$version" == v* ]] || version="v${version}"
      api_url="https://api.github.com/repos/XTLS/Xray-core/releases/tags/${version}"
    fi
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "$tmp_dir"' RETURN
    release_file="$tmp_dir/release.json"
    # Resolve the asset and its published digest through the official API.
    # Explicit asset/digest environment variables remain available as an
    # escape hatch for air-gapped or older release mirrors.
    if curl -fsSL --connect-timeout 15 "$api_url" -o "$release_file"; then
      selection="$(python3 - "$release_file" "${requested[@]}" <<'PY'
import json, sys
try:
    release = json.load(open(sys.argv[1], encoding='utf-8'))
    assets = {item.get('name'): item for item in release.get('assets', [])}
    for name in sys.argv[2:]:
        item = assets.get(name)
        if item:
            digest = item.get('digest', '')
            digest = digest.split(':', 1)[1] if digest.startswith('sha256:') else ''
            print('|'.join((name, digest, item.get('browser_download_url', ''))))
            break
except (OSError, ValueError, KeyError):
    pass
PY
)"
      if [[ -n "$selection" ]]; then
        local selected_asset selected_digest selected_url
        IFS='|' read -r selected_asset selected_digest selected_url <<< "$selection"
        asset="$selected_asset"
        url="$selected_url"
        if [[ -z "${V2PORTAL_XRAY_SHA256:-}" && -n "$selected_digest" ]]; then
          V2PORTAL_XRAY_SHA256="$selected_digest"
        fi
      fi
    fi
    if [[ -z "$url" ]]; then
      if [[ "$version" == "latest" ]]; then
        url="https://github.com/XTLS/Xray-core/releases/latest/download/${asset}"
      else
        url="https://github.com/XTLS/Xray-core/releases/download/${version}/${asset}"
      fi
    fi
    log "Downloading ${asset}"
    curl -fL --retry 3 --connect-timeout 20 "$url" -o "$tmp_dir/xray.zip"
    if [[ -n "${V2PORTAL_XRAY_SHA256:-}" ]]; then
      printf '%s  %s\n' "$V2PORTAL_XRAY_SHA256" "$tmp_dir/xray.zip" | sha256sum -c -
    elif [[ "${V2PORTAL_XRAY_REQUIRE_SHA256:-0}" == "1" ]]; then
      die "No Xray SHA-256 digest was found; set V2PORTAL_XRAY_SHA256"
    else
      warn "Xray digest unavailable; download could not be checksum-verified"
    fi
    unzip -q "$tmp_dir/xray.zip" -d "$tmp_dir/extracted"
    "$tmp_dir/extracted/xray" version >/dev/null
    install -m 0755 "$tmp_dir/extracted/xray" /usr/local/bin/xray
    rm -rf "$tmp_dir"
    trap - RETURN
    ok "Xray installed at /usr/local/bin/xray"
  }
  install_xray
else
  warn "Xray installation skipped (V2PORTAL_SKIP_XRAY=1)"
fi

log "Locating V2PORTAL source"
SCRIPT_PATH="${BASH_SOURCE[0]:-$0}"
SCRIPT_DIR="$(cd "$(dirname "$SCRIPT_PATH")" 2>/dev/null && pwd || pwd)"
SOURCE_DIR=""
TEMP_SOURCE=""
cleanup_source() {
  if [[ -n "$TEMP_SOURCE" ]]; then
    rm -rf "$TEMP_SOURCE"
  fi
}
trap cleanup_source EXIT
if [[ -f "$SCRIPT_DIR/v2portal/web.py" && -f "$SCRIPT_DIR/requirements.txt" ]]; then
  SOURCE_DIR="$SCRIPT_DIR"
else
  TEMP_SOURCE="$(mktemp -d)"
  log "Fetching $REPO_URL ($REPO_REF)"
  git clone --depth 1 --branch "$REPO_REF" "$REPO_URL" "$TEMP_SOURCE/repo"
  SOURCE_DIR="$TEMP_SOURCE/repo"
fi
[[ -f "$SOURCE_DIR/v2portal/web.py" ]] || die "Source does not contain v2portal/web.py"
if [[ "$SOURCE_DIR" != "$APP_DIR" ]]; then
  log "Copying source to $APP_DIR"
  rsync -a --delete \
    --exclude='.git/' --exclude='.venv/' --exclude='.data/' \
    --exclude='__pycache__/' --exclude='.pytest_cache/' \
    "$SOURCE_DIR"/ "$APP_DIR"/
fi

log "Creating Python virtual environment"
python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install --upgrade pip >/dev/null
"$APP_DIR/.venv/bin/pip" install -r "$APP_DIR/requirements.txt"

log "Writing protected configuration"
NEW_INSTALL=0
if [[ ! -f "$CONFIG_FILE" ]]; then
  NEW_INSTALL=1
  ADMIN_PASSWORD="${V2PORTAL_ADMIN_PASSWORD:-}"
  if [[ -z "$ADMIN_PASSWORD" ]]; then
    ADMIN_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
  fi
  SECRET_KEY="${V2PORTAL_SECRET_KEY:-$(python3 -c 'import secrets; print(secrets.token_hex(32))')}"
  if [[ "$PANEL_PORT" == "random" ]]; then
    PANEL_PORT="$(python3 -c 'import random; print(random.SystemRandom().randint(10000,20000))')"
  fi
  [[ "$PANEL_PORT" =~ ^[0-9]+$ ]] || die "Invalid panel port: $PANEL_PORT"
  (( PANEL_PORT >= 1024 && PANEL_PORT <= 65535 )) || die "Panel port must be 1024–65535"
else
  # shellcheck disable=SC1090
  . "$CONFIG_FILE"
  ADMIN_PASSWORD="${V2PORTAL_ADMIN_PASSWORD:-${ADMIN_PASSWORD:-}}"
  SECRET_KEY="${V2PORTAL_SECRET_KEY:-${SECRET_KEY:-}}"
  PANEL_PORT="${V2PORTAL_PANEL_PORT:-$PANEL_PORT}"
  DOMAIN="${V2PORTAL_DOMAIN:-$DOMAIN}"
  PUBLIC_HOST="${V2PORTAL_PUBLIC_HOST:-$PUBLIC_HOST}"
  ADMIN_USER="${V2PORTAL_ADMIN_USER:-$ADMIN_USER}"
fi
if [[ -n "$DOMAIN" && ! "$DOMAIN" =~ ^[A-Za-z0-9.-]+$ ]]; then
  die "Invalid domain; use a DNS name such as panel.example.com"
fi
[[ "$PUBLIC_HOST" =~ ^[A-Za-z0-9_.:-]+$ ]] || die "Invalid public host"
[[ "$PANEL_PORT" =~ ^[0-9]+$ ]] || die "Invalid panel port: $PANEL_PORT"
(( PANEL_PORT >= 1024 && PANEL_PORT <= 65535 )) || die "Panel port must be 1024–65535"
if [[ -z "$ADMIN_PASSWORD" || -z "$SECRET_KEY" ]]; then
  die "Existing configuration is incomplete; restore config.env or remove it for a new install"
fi
if [[ "$ENABLE_TLS" == "1" && -z "$DOMAIN" ]]; then die "TLS requires V2PORTAL_DOMAIN"; fi
if [[ "$ENABLE_TLS" == "1" && -z "${V2PORTAL_ACME_EMAIL:-}" ]]; then die "TLS requires V2PORTAL_ACME_EMAIL"; fi
SECURE_COOKIES=0
[[ "$ENABLE_TLS" == "1" ]] && SECURE_COOKIES=1
write_env() {
  local key value
  while IFS='=' read -r key value; do
    [[ -n "$key" ]] || continue
    printf '%s=%q\n' "$key" "$value" >> "$CONFIG_FILE.tmp"
  done
}
: > "$CONFIG_FILE.tmp"
write_env <<EOF
V2PORTAL_DATA_DIR=$DATA_DIR
V2PORTAL_DATABASE=$DATA_DIR/v2portal.sqlite3
V2PORTAL_XRAY_CONFIG=$DATA_DIR/xray/config.json
V2PORTAL_XRAY_BINARY=/usr/local/bin/xray
V2PORTAL_BIND=0.0.0.0
V2PORTAL_PANEL_PORT=$PANEL_PORT
V2PORTAL_ADMIN_USER=$ADMIN_USER
V2PORTAL_ADMIN_PASSWORD=$ADMIN_PASSWORD
V2PORTAL_SECRET_KEY=$SECRET_KEY
V2PORTAL_DOMAIN=$DOMAIN
V2PORTAL_PUBLIC_HOST=$PUBLIC_HOST
V2PORTAL_TELEGRAM_TOKEN=${V2PORTAL_TELEGRAM_TOKEN:-}
V2PORTAL_TELEGRAM_ADMIN_IDS=${V2PORTAL_TELEGRAM_ADMIN_IDS:-}
V2PORTAL_RELOAD_XRAY=$([[ "$SKIP_XRAY" == "1" ]] && printf 0 || printf 1)
V2PORTAL_SECURE_COOKIES=$SECURE_COOKIES
V2PORTAL_TRUST_PROXY=$([[ -n "$DOMAIN" ]] && printf 1 || printf 0)
V2PORTAL_WORKERS=2
V2PORTAL_THREADS=4
EOF
mv "$CONFIG_FILE.tmp" "$CONFIG_FILE"
chown root:root "$CONFIG_FILE"
chmod 600 "$CONFIG_FILE"
chown -R v2portal:v2portal "$DATA_DIR"
chmod 700 "$DATA_DIR"

CREDENTIALS_FILE="$CONFIG_DIR/initial-credentials.txt"
if [[ "$NEW_INSTALL" == "1" ]]; then
  PANEL_SCHEME="http"; [[ "$ENABLE_TLS" == "1" ]] && PANEL_SCHEME="https"
  if [[ -n "$DOMAIN" ]]; then PANEL_URL="$PANEL_SCHEME://$DOMAIN"; else PANEL_URL="http://$PUBLIC_HOST:$PANEL_PORT"; fi
  printf 'V2PORTAL initial login\nusername: %s\npassword: %s\npanel: %s\n' \
    "$ADMIN_USER" "$ADMIN_PASSWORD" "$PANEL_URL" > "$CREDENTIALS_FILE"
  chown root:root "$CREDENTIALS_FILE"; chmod 600 "$CREDENTIALS_FILE"
fi

log "Initializing SQLite and validating Xray configuration"
set -a; . "$CONFIG_FILE"; set +a
cd "$APP_DIR"
V2PORTAL_RELOAD_XRAY=0 "$APP_DIR/.venv/bin/python" - <<'PY'
from v2portal.web import app
from v2portal.xray import regenerate_xray
with app.app_context():
    if not regenerate_xray():
        raise SystemExit("Xray configuration validation failed; installation stopped")
print("SQLite and Xray configuration initialized")
PY

if [[ "$SKIP_SERVICES" != "1" ]]; then
  log "Installing systemd units"
  install -m 0644 "$APP_DIR/systemd-v2portal.service" /etc/systemd/system/v2portal.service
  install -m 0644 "$APP_DIR/systemd-xray.service" /etc/systemd/system/v2portal-xray.service
  if [[ -n "${V2PORTAL_TELEGRAM_TOKEN:-}" ]]; then
    install -m 0644 "$APP_DIR/systemd-telegram.service" /etc/systemd/system/v2portal-telegram.service
  else
    systemctl disable --now v2portal-telegram.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/v2portal-telegram.service
  fi
  install -m 0755 "$APP_DIR/scripts/v2portal" /usr/local/bin/v2portal
  systemctl daemon-reload
  if [[ "$SKIP_XRAY" == "1" ]]; then
    systemctl disable --now v2portal-xray.service >/dev/null 2>&1 || true
  else
    systemctl enable v2portal-xray.service
    systemctl restart v2portal-xray.service
  fi
  systemctl enable v2portal.service
  systemctl restart v2portal.service
  if [[ -n "${V2PORTAL_TELEGRAM_TOKEN:-}" ]]; then
    systemctl enable v2portal-telegram.service
    systemctl restart v2portal-telegram.service
  fi

  if [[ -n "$DOMAIN" ]]; then
    log "Configuring Nginx reverse proxy for $DOMAIN"
    cat > /etc/nginx/sites-available/v2portal <<NGINX
server {
    listen 80;
    listen [::]:80;
    server_name $DOMAIN;
    location / {
        proxy_pass http://127.0.0.1:$PANEL_PORT;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
NGINX
    ln -sf /etc/nginx/sites-available/v2portal /etc/nginx/sites-enabled/v2portal
    rm -f /etc/nginx/sites-enabled/default
    nginx -t
    systemctl enable nginx
    systemctl restart nginx
    if [[ "$ENABLE_TLS" == "1" ]]; then
      apt-get install -y --no-install-recommends certbot python3-certbot-nginx
      certbot --nginx -d "$DOMAIN" --non-interactive --agree-tos \
        --email "$V2PORTAL_ACME_EMAIL" --redirect
    fi
  fi
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q active; then
    ufw allow OpenSSH >/dev/null
    ufw allow "$PANEL_PORT"/tcp >/dev/null
    [[ -z "$DOMAIN" ]] || { ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null; }
    warn "If UFW is active, allow Xray ports 20000:45000/tcp and /udp for clients"
  fi
else
  warn "Services not started (V2PORTAL_SKIP_SERVICES=1)"
fi

install -m 0755 "$APP_DIR/scripts/v2portal" /usr/local/bin/v2portal
cleanup_source
trap - EXIT

PANEL_SCHEME="http"; [[ "$ENABLE_TLS" == "1" ]] && PANEL_SCHEME="https"
if [[ -n "$DOMAIN" ]]; then PANEL_URL="$PANEL_SCHEME://$DOMAIN"; else PANEL_URL="http://$PUBLIC_HOST:$PANEL_PORT"; fi
printf '\n%b\n' "${GREEN}============================================================${NC}"
printf '%b\n' "${GREEN} V2PORTAL is installed${NC}"
printf '%b\n' "${CYAN}------------------------------------------------------------${NC}"
printf 'Panel:        %s\n' "$PANEL_URL"
printf 'Username:     %s\n' "$ADMIN_USER"
if [[ "$NEW_INSTALL" == "1" ]]; then printf 'Password:     %s\n' "$ADMIN_PASSWORD"; else printf 'Password:     unchanged (see your existing credentials)\n'; fi
printf 'SQLite:       %s\n' "$DATA_DIR/v2portal.sqlite3"
printf 'Telegram bot: %s\n' "$([[ -n "${V2PORTAL_TELEGRAM_TOKEN:-}" ]] && printf enabled || printf disabled)"
printf 'Manage:       v2portal status | v2portal restart | v2portal upgrade\n'
printf '%b\n' "${YELLOW}Set V2PORTAL_DOMAIN and DNS before using client subscription links.${NC}"
printf '%b\n' "${GREEN}============================================================${NC}"
