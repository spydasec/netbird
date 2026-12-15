#!/usr/bin/env python3
"""Write the install scripts attached to the fork's releases.

  install-client.sh    installs the NetBird client from this fork's release
                       binaries; generated from upstream's
                       release_files/install.sh
  install-server.sh    self-hosted server (Caddy, optional PostgreSQL,
                       reverse proxy and CrowdSec)
  install-relay.sh     standalone relay
  install-signal.sh    standalone Signal server
  install-proxy.sh     standalone reverse proxy
  install-standby.sh   active/standby failover for install-server.sh
  install-client.ps1   installs the NetBird client and desktop app on Windows

The last seven live in .github/fork/scripts with @@GITHUB_OWNER@@,
@@DOCKERHUB_NAMESPACE@@ and @@IMAGE_TAG@@ placeholders, which are filled in
here so each release's scripts deploy that release's images.
install-server.sh also gets @@MCP_READ_TOOLS@@, the read-only tools of the
MCP catalog (management/internals/modules/mcpapi/catalog.go), so its
read-only choice names only tools this release's server knows.
It also gets @@DASHBOARD_TAG@@, the newest fork release of the dashboard
image on Docker Hub (or DASHBOARD_TAG when set), so a later dashboard release
does not change what an older server release installs.

Each edit to upstream's install.sh must match exactly once. If upstream
changes the script so that an edit no longer applies, this fails instead of
publishing a half-converted script.

It also writes OUT_DIR/version, the upstream version the release is built
from (0.83.1 for v0.83.1-1), which is what the binaries report. Attached to every release, it is served at
releases/latest/download/version, which the fork's binaries check for updates
in place of https://pkgs.netbird.io/releases/latest/version.

Usage: release-scripts.py OUT_DIR
Environment: GITHUB_OWNER (owner of the fork's repository),
             DOCKERHUB_NAMESPACE (Docker Hub namespace of the fork's images),
             RELEASE_TAG (the release's tag, e.g. v0.83.1-1),
             DASHBOARD_TAG (optional: the dashboard image tag to pin)
"""

import json
import os
import pathlib
import re
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPTS = pathlib.Path(__file__).resolve().parent / "scripts"
SERVICE_SCRIPTS = [
    "install-server.sh",
    "install-relay.sh",
    "install-signal.sh",
    "install-proxy.sh",
    "install-standby.sh",
    "install-client.ps1",
]


def replace_once(text: str, old: str, new: str, script: str) -> str:
    count = text.count(old)
    if count != 1:
        sys.exit(f"error: {script}: expected exactly one match for {old!r}, found {count}")
    return text.replace(old, new)


# Shell functions added to install-client.sh for the Linux desktop app.
UI_FUNCTIONS = r"""UI_VARIANT=""
UI_PKG_TOOL=""

# Prints the version the package manager would install, or nothing.
ui_pkg_version() {
    case "$UI_PKG_TOOL" in
        apt-get) apt-cache policy "$1" 2>/dev/null | sed -n 's/^ *Candidate: *//p' | grep -v '^(none)$' || true ;;
        dnf|yum) "$UI_PKG_TOOL" -q repoquery --qf '%{version}\n' "$1" 2>/dev/null | sort -V | tail -n 1 ;;
        zypper) LC_ALL=C zypper -nq info "$1" 2>/dev/null | sed -n 's/^Version *: *//p' | head -n 1 ;;
        pacman) LC_ALL=C pacman -Si "$1" 2>/dev/null | sed -n 's/^Version *: *//p' | head -n 1 ;;
    esac
}

install_ui_libraries() {
    for tool in apt-get dnf yum zypper pacman; do
        if command -v "$tool" > /dev/null; then
            UI_PKG_TOOL="$tool"
            break
        fi
    done
    case "$UI_PKG_TOOL" in
        apt-get)
            ${SUDO} apt-get update -qq
            GTK4="libgtk-4-1" WEBKIT6="libwebkitgtk-6.0-4" GTK3="libgtk-3-0" WEBKIT41="libwebkit2gtk-4.1-0" ;;
        dnf|yum) GTK4="gtk4" WEBKIT6="webkitgtk6.0" GTK3="gtk3" WEBKIT41="webkit2gtk4.1" ;;
        zypper) GTK4="libgtk-4-1" WEBKIT6="libwebkitgtk-6_0-4" GTK3="libgtk-3-0" WEBKIT41="libwebkit2gtk-4_1-0" ;;
        pacman) GTK4="gtk4" WEBKIT6="webkitgtk-6.0" GTK3="gtk3" WEBKIT41="webkit2gtk-4.1" ;;
        *)
            echo "No supported package manager found: the NetBird UI needs GTK 4.14+ and WebKitGTK 6.0"
            return 0
        ;;
    esac

    gtk4_version="$(ui_pkg_version "$GTK4")"
    if [ -n "$(ui_pkg_version "$WEBKIT6")" ] && [ -n "$gtk4_version" ] \
        && version_greater_equal "${gtk4_version#*:}" "4.14"; then
        UI_LIBS="$GTK4 $WEBKIT6"
    elif [ "$ARCH" = "amd64" ] && [ -n "$(ui_pkg_version "$WEBKIT41")" ]; then
        echo "GTK 4.14+ or WebKitGTK 6.0 is not available: installing the GTK3 build of the NetBird UI"
        UI_VARIANT="-gtk3"
        UI_LIBS="$GTK3 $WEBKIT41"
    else
        echo "The NetBird UI needs GTK 4.14+ with WebKitGTK 6.0, or on amd64 GTK3 with WebKitGTK 4.1;"
        echo "this system's package manager provides neither"
        return 1
    fi

    echo "Installing the NetBird UI libraries: $UI_LIBS xdg-utils"
    case "$UI_PKG_TOOL" in
        apt-get) ${SUDO} env DEBIAN_FRONTEND=noninteractive apt-get install -y $UI_LIBS xdg-utils ;;
        dnf|yum) ${SUDO} "$UI_PKG_TOOL" -y install $UI_LIBS xdg-utils ;;
        zypper) ${SUDO} zypper -n install $UI_LIBS xdg-utils ;;
        pacman) ${SUDO} pacman -S --needed --noconfirm $UI_LIBS xdg-utils ;;
    esac
}

install_ui_app() {
    if [ "$OS_TYPE" = "linux" ]; then
        install_ui_libraries
    fi
    download_release_binary "$UI_APP"
}

"""


def install_client_sh(owner: str) -> str:
    script = "release_files/install.sh"
    text = (ROOT / script).read_text()
    edits = [
        # Releases come from this fork.
        ('OWNER="netbirdio"', f'OWNER="{owner}"'),
        # "latest" is looked up on GitHub, not on upstream's package server.
        (
            'local URL="https://pkgs.netbird.io/releases/latest"',
            'local URL="https://api.github.com/repos/${OWNER}/${REPO}/releases/latest"',
        ),
        # Accept fork tags such as v0.83.1-1. No \" or \s: grep 3.8+ warns on them.
        (
            "grep -Eo '\\\"tag_name\\\":\\s*\\\"v([0-9]+\\.){2}[0-9]+\"'",
            "grep -Eo '\"tag_name\":[[:space:]]*\"v([0-9]+\\.){2}[0-9]+(-[0-9A-Za-z.]+)?\"'",
        ),
        (
            "grep -oE 'v[0-9]+\\.[0-9]+\\.[0-9]+'",
            "grep -oE 'v[0-9]+\\.[0-9]+\\.[0-9]+(-[0-9A-Za-z.]+)?'",
        ),
        # The fork has no apt/yum repositories, Homebrew tap or macOS installer:
        # always install the release binaries (upstream's USE_BIN_INSTALL mode).
        (
            'PACKAGE_MANAGER="bin"\nINSTALL_DIR=""\n',
            'PACKAGE_MANAGER="bin"\nINSTALL_DIR=""\n'
            "# Fork releases are installed from their binaries.\n"
            "USE_BIN_INSTALL=true\n",
        ),
        # On macOS the app comes from NetBird's signed .zip; fork releases
        # attach an ad-hoc signed one in the same layout (fork-release.yml).
        (
            '_${OS_TYPE}_${ARCH}_signed.zip"',
            '_${OS_TYPE}_${ARCH}_app.zip"',
        ),
        # The Linux UI archives hold a bare binary: install its libraries with
        # the system package manager, and use the GTK3 build where GTK 4.14 or
        # WebKitGTK 6.0 is missing.
        (
            'BINARY_NAME="$1-${OS_TYPE}_${BINARY_BASE_NAME}"',
            'BINARY_NAME="$1-${OS_TYPE}${UI_VARIANT}_${BINARY_BASE_NAME}"',
        ),
        (
            'install_ui download_release_binary "$UI_APP"',
            "install_ui install_ui_app",
        ),
        ("install_native_binaries() {\n", UI_FUNCTIONS + "install_native_binaries() {\n"),
        # A UI that cannot be installed must not stop the client install.
        (
            '              INSTALL_DIR="/usr/bin"\n',
            '              INSTALL_DIR="/usr/bin"\n              UI_INSTALL_OPTIONAL=true\n',
        ),
        # Without awk (openSUSE minimal) this aborted --update after the service
        # was already uninstalled.
        (
            "NB_UI_PROC=$(ps -ef | grep \"[n]etbird-ui\" | awk '{print $2}')",
            "NB_UI_PROC=$(pgrep -x netbird-ui || true)",
        ),
        ('kill -9 "$NB_UI_PROC"', "kill -9 $NB_UI_PROC"),
        # Anchored on the line above: functions further down have their own set -e.
        (
            "physk/netbird-installer\nset -e\n",
            "physk/netbird-installer\n"
            f"# Installs the NetBird client from the {owner}/netbird releases:\n"
            "#\n"
            f"#   curl -fsSL https://github.com/{owner}/netbird/releases/latest/download/install-client.sh | sh\n"
            "#\n"
            "# Generated from upstream's release_files/install.sh by\n"
            "# .github/fork/release-scripts.py.\n"
            "set -e\n",
        ),
    ]
    for old, new in edits:
        text = replace_once(text, old, new, script)
    return text


def mcp_read_tools() -> str:
    catalog = (ROOT / "management/internals/modules/mcpapi/catalog.go").read_text()
    tools = re.findall(r'^\s*read\("([a-z_]+)"', catalog, re.MULTILINE)
    if len(tools) < 10 or "list_peers" not in tools:
        sys.exit(f"error: found only {len(tools)} read-only MCP tools in catalog.go")
    return ",".join(tools)


def dashboard_tag(namespace: str) -> str:
    """Newest fork release tag of NAMESPACE/netbird-dashboard on Docker Hub.

    Fork releases are tagged 2.97.0-1 (<upstream version>-<N>). The -rootless
    and -ubi variants and latest are skipped.
    """
    pattern = re.compile(r"(\d+)\.(\d+)\.(\d+)-(\d+)")
    url = f"https://hub.docker.com/v2/repositories/{namespace}/netbird-dashboard/tags?page_size=100"
    best = None
    while url:
        try:
            with urllib.request.urlopen(url, timeout=30) as resp:
                page = json.load(resp)
        except OSError as err:
            sys.exit(f"error: listing {namespace}/netbird-dashboard tags on Docker Hub: {err}")
        for tag in page.get("results", []):
            m = pattern.fullmatch(tag["name"])
            if m:
                key = tuple(int(g) for g in m.groups())
                if best is None or key > best[0]:
                    best = (key, tag["name"])
        url = page.get("next")
    if best is None:
        sys.exit(f"error: no {namespace}/netbird-dashboard image tagged like 2.97.0-1 on Docker Hub")
    return best[1]


def service_script(name: str, values: dict[str, str]) -> str:
    text = (SCRIPTS / name).read_text()
    for key, value in values.items():
        text = text.replace(f"@@{key}@@", value)
    left = sorted(set(re.findall(r"@@[A-Z_]+@@", text)))
    if left:
        sys.exit(f"error: {name}: placeholders left unfilled: {', '.join(left)}")
    if "netbirdio/" in text:
        sys.exit(f"error: {name} references a netbirdio image")
    return text


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    owner = os.environ.get("GITHUB_OWNER") or sys.exit("error: set GITHUB_OWNER")
    namespace = os.environ.get("DOCKERHUB_NAMESPACE") or sys.exit("error: set DOCKERHUB_NAMESPACE")
    tag = os.environ.get("RELEASE_TAG") or sys.exit("error: set RELEASE_TAG")
    if not re.fullmatch(r"v\d+\.\d+\.\d+-\d+", tag):
        sys.exit(f"error: RELEASE_TAG {tag!r} must look like v0.83.1-1")
    values = {
        "GITHUB_OWNER": owner,
        "DOCKERHUB_NAMESPACE": namespace,
        # Image tags drop the tag's leading v.
        "IMAGE_TAG": tag[1:],
        "MCP_READ_TOOLS": mcp_read_tools(),
        "DASHBOARD_TAG": os.environ.get("DASHBOARD_TAG") or dashboard_tag(namespace),
    }

    out = pathlib.Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    scripts = [("install-client.sh", install_client_sh(owner))]
    scripts += [(name, service_script(name, values)) for name in SERVICE_SCRIPTS]
    print(f"dashboard image: {namespace}/netbird-dashboard:{values['DASHBOARD_TAG']}")
    for name, text in scripts:
        path = out / name
        path.write_text(text)
        path.chmod(0o755)
        print(f"wrote {path}")
    # The binaries report the upstream version without the -N suffix
    # (see goreleaser-config.sh), so the version file they compare with does too.
    (out / "version").write_text(tag[1:].split("-", 1)[0] + "\n")
    print(f"wrote {out / 'version'}")


if __name__ == "__main__":
    main()
