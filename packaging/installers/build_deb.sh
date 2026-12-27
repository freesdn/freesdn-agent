#!/usr/bin/env bash
# =============================================================================
# FreeSDN Agent — Debian/Ubuntu Package Builder
#
# Usage:
#   ./build_deb.sh <version> <binary_path>
#   ./build_deb.sh 0.4.0 dist/freesdn-agent
#
# Output: freesdn-agent_<version>_amd64.deb
# =============================================================================
set -euo pipefail

VERSION="${1:?Usage: build_deb.sh <version> <binary_path>}"
BINARY="${2:?Usage: build_deb.sh <version> <binary_path>}"

# Validate version format
if ! echo "$VERSION" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.]+)?$'; then
    echo "ERROR: Invalid version format: $VERSION"
    exit 1
fi
PKG_NAME="freesdn-agent"
ARCH="amd64"
INSTALL_DIR="/opt/freesdn-agent"
OUTPUT="${PKG_NAME}_${VERSION}_${ARCH}.deb"

# Validate binary exists
if [ ! -f "$BINARY" ]; then
    echo "ERROR: Binary not found: $BINARY"
    exit 1
fi

# Create temporary build directory
BUILD_DIR=$(mktemp -d)
trap 'rm -rf "$BUILD_DIR"' EXIT

echo "Building ${OUTPUT} ..."

# -- Directory structure --
mkdir -p "${BUILD_DIR}${INSTALL_DIR}/bin"
mkdir -p "${BUILD_DIR}${INSTALL_DIR}/config"
mkdir -p "${BUILD_DIR}/usr/local/bin"
mkdir -p "${BUILD_DIR}/etc/systemd/system"
mkdir -p "${BUILD_DIR}/var/log/freesdn-agent"
mkdir -p "${BUILD_DIR}/DEBIAN"

# -- Install binary --
cp "$BINARY" "${BUILD_DIR}${INSTALL_DIR}/bin/freesdn-agent"
chmod 755 "${BUILD_DIR}${INSTALL_DIR}/bin/freesdn-agent"

# -- Symlink in PATH --
ln -sf "${INSTALL_DIR}/bin/freesdn-agent" "${BUILD_DIR}/usr/local/bin/freesdn-agent"

# -- systemd unit --
cat > "${BUILD_DIR}/etc/systemd/system/freesdn-agent.service" << 'UNIT'
[Unit]
Description=FreeSDN Agent - Network Discovery Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/opt/freesdn-agent/bin/freesdn-agent daemon
Restart=always
RestartSec=10
User=freesdn-agent
Group=freesdn-agent
# The service account is created --no-create-home, and the daemon resolves its
# config through appdirs.user_config_dir (XDG). Without this the daemon looks
# under a home that does not exist, while `sudo freesdn-agent register` writes
# to /root/.config -- which ProtectHome=true then hides from it. The daemon
# reported "Agent not registered" after a textbook install. Pin one path both
# sides use; it is inside ReadWritePaths and chowned to the service user.
Environment=XDG_CONFIG_HOME=/opt/freesdn-agent/config
AmbientCapabilities=CAP_NET_RAW

StandardOutput=journal
StandardError=journal
SyslogIdentifier=freesdn-agent

ProtectSystem=strict
ReadWritePaths=/opt/freesdn-agent /var/log/freesdn-agent
PrivateTmp=true
NoNewPrivileges=true
ProtectHome=true
ProtectKernelTunables=true
ProtectControlGroups=true

[Install]
WantedBy=multi-user.target
UNIT

# -- DEBIAN/control --
INSTALLED_SIZE=$(du -sk "${BUILD_DIR}" | awk '{print $1}')
cat > "${BUILD_DIR}/DEBIAN/control" << EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Maintainer: FreeSDN Team <contact@freesdn.org>
Description: FreeSDN Agent - Network Discovery Daemon
 Headless network discovery agent that connects to the FreeSDN
 control plane via WebSocket for remote site scanning, L2/L3
 discovery (ARP, LLDP, CDP, SNMP), and device management.
 .
 Supports 14 discovery protocols, passive listeners (LLDP, CDP,
 SNMP traps, syslog), scheduled scans, and auto-updates.
Homepage: https://github.com/freesdn/freesdn-agent
EOF

# -- DEBIAN/postinst --
cat > "${BUILD_DIR}/DEBIAN/postinst" << 'EOF'
#!/bin/sh
set -e

# Create dedicated service user
if ! id -u freesdn-agent >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin freesdn-agent
fi

# Ensure directories are owned by service user
chown -R freesdn-agent:freesdn-agent /opt/freesdn-agent /var/log/freesdn-agent 2>/dev/null || true

# File capabilities make the PyInstaller one-file parent non-dumpable, which
# prevents its child from validating /proc/<parent>/exe and aborts startup.
# The unit grants CAP_NET_RAW through AmbientCapabilities instead. Clear any
# legacy file capability on upgrade; direct raw-socket CLI use still needs root.
setcap -r /opt/freesdn-agent/bin/freesdn-agent 2>/dev/null || true

# An update the agent staged itself but never started is over: this package brought another
# binary. Its marker would count that binary's first start as the update's, and a second
# start within a minute would put the old version back.
rm -f /opt/freesdn-agent/bin/.freesdn-rollback /opt/freesdn-agent/bin/freesdn-agent.bak

systemctl daemon-reload

# An upgrade: dpkg names the version it replaces. The service keeps the state it had, and
# one that was running gets the new binary now.
if [ "$1" = "configure" ] && [ -n "$2" ]; then
    CONFIG="/opt/freesdn-agent/config/FreeSDN Agent/config.json"
    # Packages up to 1.0.4 stopped and disabled the service when they were replaced, which
    # has just happened. A registered agent is started again: it would stay offline.
    if dpkg --compare-versions "$2" le 1.0.4 \
        && grep -q '"agent_id": *"[^"]' "$CONFIG" 2>/dev/null; then
        systemctl enable freesdn-agent || true
        systemctl restart freesdn-agent || true
    else
        systemctl try-restart freesdn-agent || true
    fi
    echo "FreeSDN Agent upgraded from $2."
    exit 0
fi

echo ""
echo "FreeSDN Agent installed."
echo ""
echo "Next steps:"
echo "  1. Register:  sudo -u freesdn-agent env XDG_CONFIG_HOME=/opt/freesdn-agent/config \\"
echo "                  /opt/freesdn-agent/bin/freesdn-agent register \\"
echo "                    --server https://freesdn.example.com --site-id <SITE-UUID>"
echo "                (--site-id is required; the backend rejects a registration without it)"
echo "                (registering as root writes to /root/.config, which the daemon cannot read)"
echo "                (the agent key goes to /opt/freesdn-agent/config/FreeSDN Agent/agent.key, mode 600)"
echo "  2. Approve the agent in FreeSDN UI → Agents"
echo "  3. Start:     sudo systemctl enable --now freesdn-agent"
echo ""
EOF
chmod 755 "${BUILD_DIR}/DEBIAN/postinst"

# -- DEBIAN/prerm --
cat > "${BUILD_DIR}/DEBIAN/prerm" << 'EOF'
#!/bin/sh
set -e
# Only when the package goes. On an upgrade the service stays as it is and the new
# package's postinst restarts it; this used to leave every upgraded agent off for good.
case "$1" in
    upgrade|failed-upgrade) exit 0 ;;
esac
if systemctl is-active --quiet freesdn-agent 2>/dev/null; then
    systemctl stop freesdn-agent || true
fi
if systemctl is-enabled --quiet freesdn-agent 2>/dev/null; then
    systemctl disable freesdn-agent || true
fi
EOF
chmod 755 "${BUILD_DIR}/DEBIAN/prerm"

# -- DEBIAN/postrm --
cat > "${BUILD_DIR}/DEBIAN/postrm" << 'EOF'
#!/bin/sh
set -e
if [ "$1" = "purge" ]; then
    rm -rf /opt/freesdn-agent
    rm -rf /var/log/freesdn-agent
fi
systemctl daemon-reload || true
EOF
chmod 755 "${BUILD_DIR}/DEBIAN/postrm"

# -- Build .deb --
dpkg-deb --build --root-owner-group "$BUILD_DIR" "$OUTPUT"

echo "Built: $OUTPUT ($(du -h "$OUTPUT" | awk '{print $1}'))"
sha256sum "$OUTPUT"
