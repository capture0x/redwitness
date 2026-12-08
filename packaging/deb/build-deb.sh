#!/usr/bin/env bash
# Builds dist/redwitness_<version>_all.deb from the files tracked in git.
#   packaging/deb/build-deb.sh            version from frontend/package.json
#   packaging/deb/build-deb.sh 1.2.0      explicit version
set -euo pipefail
cd "$(dirname "$0")/../.."
VERSION="${1:-$(python3 -c 'import json;print(json.load(open("frontend/package.json"))["version"])')}"
VERSION="${VERSION#v}"
OUT="dist/redwitness_${VERSION}_all.deb"
ROOT="$(mktemp -d)"; trap 'rm -rf "$ROOT"' EXIT
SHARE="$ROOT/usr/share/redwitness"
mkdir -p "$SHARE" "$ROOT/usr/bin" "$ROOT/usr/share/applications" "$ROOT/DEBIAN" "$ROOT/usr/share/doc/redwitness"

# application files: only what git tracks, without tests, docs and development tooling
git ls-files -z -- backend frontend runner browser-runner db scripts sandbox/mock_llm.py docker-compose.yml install.sh .env.example LICENSE README.md \
  ':!backend/tests' ':!frontend/e2e' | tar --null -T - -cf - | tar -xf - -C "$SHARE"
echo "$VERSION" > "$SHARE/VERSION"

install -m 755 packaging/deb/redwitness "$ROOT/usr/bin/redwitness"
install -m 644 packaging/deb/redwitness.desktop "$ROOT/usr/share/applications/redwitness.desktop"
for s in 48 64 128 256; do
  d="$ROOT/usr/share/icons/hicolor/${s}x${s}/apps"; mkdir -p "$d"
  python3 -c "import sys;from PIL import Image;Image.open('frontend/app/brand-mark.png').convert('RGBA').resize(($s,$s),Image.LANCZOS).save(sys.argv[1])" "$d/redwitness.png"
done
mkdir -p "$ROOT/usr/share/pixmaps"; cp "$ROOT/usr/share/icons/hicolor/256x256/apps/redwitness.png" "$ROOT/usr/share/pixmaps/redwitness.png"
cp LICENSE "$ROOT/usr/share/doc/redwitness/copyright"

SIZE="$(du -sk "$ROOT/usr" | cut -f1)"
cat > "$ROOT/DEBIAN/control" <<CTRL
Package: redwitness
Version: $VERSION
Section: net
Priority: optional
Architecture: all
Installed-Size: $SIZE
Depends: bash, coreutils, docker.io | docker-ce | docker-engine
Recommends: docker-compose-v2 | docker-compose-plugin | docker-compose (>= 2), xdg-utils
Maintainer: RedWitness <https://github.com/capture0x/redwitness>
Homepage: https://github.com/capture0x/redwitness
Description: AI penetration testing platform for LLM applications
 Finds prompt injection, jailbreaks, system prompt leaks, data exfiltration
 and tool abuse in chatbots, RAG pipelines, AI agents and MCP servers.
 Every test runs inside a signed authorization scope and every finding is
 confirmed by replay and mapped to the OWASP LLM Top 10.
 .
 Run 'redwitness' or open RedWitness from the application menu. The stack
 runs locally in Docker; the web UI is on http://localhost:3000.
CTRL
cat > "$ROOT/DEBIAN/postinst" <<'POST'
#!/bin/sh
set -e
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q /usr/share/applications || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -t /usr/share/icons/hicolor || true
echo "RedWitness installed. Start it with: redwitness   (or from the application menu)"
echo "Your user needs Docker access: sudo usermod -aG docker \$USER, then log out and back in."
exit 0
POST
cat > "$ROOT/DEBIAN/postrm" <<'POST'
#!/bin/sh
set -e
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q /usr/share/applications || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -t /usr/share/icons/hicolor || true
exit 0
POST
chmod 755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/postrm"
find "$ROOT" -type d -exec chmod 755 {} +
mkdir -p dist
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT" >/dev/null
echo "$OUT ($(du -h "$OUT" | cut -f1))"
