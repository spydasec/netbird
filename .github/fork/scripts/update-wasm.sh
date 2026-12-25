#!/usr/bin/env bash
#
# Updates the browser client (WebAssembly) that a server from install-server.sh
# serves at https://<domain>/wasm/ for the dashboard's browser SSH and RDP. Run
# it in the server's install directory:
#
#   curl -fsSLO https://github.com/@@GITHUB_OWNER@@/netbird/releases/latest/download/update-wasm.sh
#   bash update-wasm.sh            # this script's release
#   bash update-wasm.sh 0.86.0-5   # or a given one
#
# It downloads the release's client, checks it against the release's checksums,
# points the dashboard at it and removes the older ones.

set -euo pipefail

VERSION="${1:-@@IMAGE_TAG@@}"
VERSION="${VERSION#v}"
RELEASE_URL="https://github.com/@@GITHUB_OWNER@@/netbird/releases/download/v${VERSION}"
NAME="netbird_${VERSION}.wasm"

die() {
  echo "ERROR: $*" >&2
  exit 1
}

[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+$ ]] || die "the version must look like 0.86.0-5, not '$VERSION'."
for f in docker-compose.yml Caddyfile; do
  [[ -f "$f" ]] || die "no $f here. Run this in the NetBird server's install directory."
done
grep -q 'handle /wasm/\*' Caddyfile ||
  die "this server does not serve the browser client itself (no /wasm/ route in the Caddyfile)."

# NETBIRD_WASM_PATH=URL in an env file, or NETBIRD_WASM_PATH: URL in compose,
# where URL is a client this server serves: https://<domain>/wasm/netbird_<version>.wasm.
WASM_URL='https://[^/"'"'"'[:space:]]+/wasm/netbird_[0-9][^/"'"'"'[:space:]]*[.]wasm'
WASM_SETTING="^[[:space:]]*(-[[:space:]]*)?(export[[:space:]]+)?NETBIRD_WASM_PATH[[:space:]]*[=:][[:space:]]*[\"']?${WASM_URL}"

# The files here that point NETBIRD_WASM_PATH at this server's /wasm/.
files=()
while IFS= read -r f; do
  files+=("$f")
done < <(find . -maxdepth 1 -type f -exec grep -lE "$WASM_SETTING" {} + 2>/dev/null | sort)
if [[ ${#files[@]} -eq 0 ]]; then
  die "no file here sets NETBIRD_WASM_PATH to this server's /wasm/ path, so there is nothing to update."
fi

settings="$(grep -hoE "$WASM_SETTING" "${files[@]}")"
host="$(grep -oE 'https://[^/"'"'"'[:space:]]+' <<<"$settings" | head -1)"
url="${host}/wasm/${NAME}"
if ! grep -qvF "$url" <<<"$settings" && [[ -f "wasm/$NAME.gz" ]]; then
  echo "The browser client is already ${VERSION}."
  exit 0
fi

mkdir -p wasm
tmp="$(mktemp -d wasm/.update.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT

echo "Downloading ${NAME}..."
curl -fsSL --proto '=https' --retry 3 -o "$tmp/$NAME" "$RELEASE_URL/$NAME" ||
  die "could not download $RELEASE_URL/$NAME."
sums="$(curl -fsSL --proto '=https' --retry 3 "$RELEASE_URL/netbird_${VERSION}_checksums.txt")" ||
  die "could not download the release's checksums."
expected="$(awk -v f="$NAME" '$2 == f { print $1 }' <<<"$sums")"
actual="$(sha256sum "$tmp/$NAME" | awk '{ print $1 }')"
[[ -n "$expected" && "$expected" == "$actual" ]] || die "$NAME does not match the release's checksum."

# Caddy sends the gzip copy, about a quarter of the size.
gzip -k "$tmp/$NAME"
chmod 644 "$tmp/$NAME" "$tmp/$NAME.gz"
mv -f "$tmp/$NAME" "$tmp/$NAME.gz" wasm/

for f in "${files[@]}"; do
  sed -i -E "/${WASM_SETTING//\//\\/}/s#${WASM_URL}#${url}#" "$f"
  echo "Updated NETBIRD_WASM_PATH in ${f#./}"
done
docker compose up -d dashboard

for f in wasm/netbird_*.wasm wasm/netbird_*.wasm.gz; do
  [[ -e "$f" && "$f" != "wasm/$NAME" && "$f" != "wasm/$NAME.gz" ]] && rm -f "$f"
done
echo "The dashboard now loads the browser client ${VERSION} from ${url}"
