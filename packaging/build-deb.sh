#!/usr/bin/env bash
# Build a Debian package for SentryCode: /usr/bin/sentry + desktop entry + SVG icon.
# Usage: packaging/build-deb.sh [output-dir]   (default: dist/)
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
out="${1:-$root/dist}"
version="$(grep -m1 '^version' "$root/Cargo.toml" | sed 's/.*"\(.*\)"/\1/')"
arch="$(dpkg --print-architecture 2>/dev/null || echo amd64)"

cargo build --release --manifest-path "$root/Cargo.toml" -p sentry-cli

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

mkdir -p "$stage/DEBIAN" "$stage/usr/bin" \
  "$stage/usr/share/applications" \
  "$stage/usr/share/icons/hicolor/scalable/apps" \
  "$stage/usr/share/doc/sentrycode"

install -m755 "$root/target/release/sentry" "$stage/usr/bin/sentry"
install -m644 "$root/packaging/sentrycode.desktop" "$stage/usr/share/applications/sentrycode.desktop"
install -m644 "$root/packaging/sentrycode.svg" "$stage/usr/share/icons/hicolor/scalable/apps/sentrycode.svg"
install -m644 "$root/README.md" "$stage/usr/share/doc/sentrycode/README.md"

cat > "$stage/DEBIAN/control" <<EOF
Package: sentrycode
Version: $version
Section: devel
Priority: optional
Architecture: $arch
Maintainer: SentryCode
Description: Behavior auditor and honeytoken trap for AI coding agents
 Captures agent activity via Linux procfs, plants honeytokens, enforces
 YAML policies (post-hoc SIGKILL containment), forecasts next-version
 capabilities, and ships a self-contained offline HTML dashboard
 (launch with "sentry ui" or from the applications menu).
EOF

mkdir -p "$out"
deb="$out/sentrycode_${version}_${arch}.deb"
dpkg-deb --build --root-owner-group "$stage" "$deb"
echo "built $deb"
