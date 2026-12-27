#!/usr/bin/env bash
# =============================================================================
# FreeSDN Agent — macOS Package Builder
#
# Usage:
#   ./build_pkg.sh <version> <binary_path>
#   ./build_pkg.sh 0.4.0 dist/freesdn-agent
#
# Output: freesdn-agent-<version>-macos.pkg
#
# The program and a link to it, no service: a LaunchDaemon needs an account of its own, and
# one that can read the agent key. No release publishes this package.
# =============================================================================
set -euo pipefail

VERSION="${1:?Usage: build_pkg.sh <version> <binary_path>}"
BINARY="${2:?Usage: build_pkg.sh <version> <binary_path>}"
PKG_ID="com.freesdn.agent"
INSTALL_DIR="/Applications/FreeSDN Agent"
OUTPUT="freesdn-agent-${VERSION}-macos.pkg"

if [ ! -f "$BINARY" ]; then
    echo "ERROR: Binary not found: $BINARY"
    exit 1
fi

BUILD_DIR=$(mktemp -d)
SCRIPTS_DIR=$(mktemp -d)
trap 'rm -rf "$BUILD_DIR" "$SCRIPTS_DIR"' EXIT

echo "Building ${OUTPUT} ..."

# -- Install payload --
mkdir -p "${BUILD_DIR}${INSTALL_DIR}"
cp "$BINARY" "${BUILD_DIR}${INSTALL_DIR}/freesdn-agent"
chmod 755 "${BUILD_DIR}${INSTALL_DIR}/freesdn-agent"

# -- Symlink in PATH --
mkdir -p "${BUILD_DIR}/usr/local/bin"
ln -sf "/Applications/FreeSDN Agent/freesdn-agent" "${BUILD_DIR}/usr/local/bin/freesdn-agent"

# -- Post-install script --
cat > "${SCRIPTS_DIR}/postinstall" << 'EOF'
#!/bin/sh
set -e
echo ""
echo "FreeSDN Agent installed."
echo ""
echo "Next steps:"
echo "  1. Register:  freesdn-agent register --server https://freesdn.example.com \\"
echo "                  --site-id <SITE-UUID>"
echo "                (--site-id is required; the backend rejects a registration without it)"
echo "  2. Approve the agent in FreeSDN UI → Agents"
echo "  3. Start:     freesdn-agent daemon"
echo "                (as the account that registered it: its keychain has the agent key)"
echo ""
EOF
chmod 755 "${SCRIPTS_DIR}/postinstall"

# -- Build component package --
pkgbuild \
    --root "$BUILD_DIR" \
    --identifier "$PKG_ID" \
    --version "$VERSION" \
    --scripts "$SCRIPTS_DIR" \
    --install-location "/" \
    "${OUTPUT}"

echo "Built: $OUTPUT ($(du -h "$OUTPUT" | awk '{print $1}'))"
shasum -a 256 "$OUTPUT"
