#!/usr/bin/env bash
# Build the Linux release of Shield PassVault:
#   - shield-passvault_<version>_<arch>.deb    installable package (menu entry, icon, `shield-passvault` command)
#   - ShieldPassVault-<version>-linux-<machine> portable single-file program
#
# Usage:  packaging/linux/build.sh [output-dir]      (default: ./dist)
# Needs a Python with pyinstaller and requirements.txt installed; set PYTHON to use
# a specific one, e.g.  PYTHON=.venv/bin/python packaging/linux/build.sh ~/Downloads
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="$(mkdir -p "${1:-$ROOT/dist}" && cd "${1:-$ROOT/dist}" && pwd)"
PY="${PYTHON:-python3}"
VERSION="$("$PY" "$ROOT/app.py" --version | awk '{print $NF}')"
ARCH="$(dpkg --print-architecture)"
MACHINE="$(uname -m)"
BUILD="$(mktemp -d)"
trap 'rm -rf "$BUILD"' EXIT

echo "Building Shield PassVault $VERSION for $ARCH ..."
common=(--noconfirm --clean --log-level WARN --name shield-passvault
        --add-data "$ROOT/assets:assets"
        --workpath "$BUILD/work" --specpath "$BUILD")
"$PY" -m PyInstaller "${common[@]}" --onedir  --distpath "$BUILD/onedir"  "$ROOT/app.py"
"$PY" -m PyInstaller "${common[@]}" --onefile --distpath "$BUILD/onefile" "$ROOT/app.py"
# Both builds must load every bundled part (crypto, QR reader, word list, logo).
"$BUILD/onedir/shield-passvault/shield-passvault" --self-test
"$BUILD/onefile/shield-passvault" --self-test

# ---- .deb package -------------------------------------------------------
PKG="$BUILD/deb"
install -d "$PKG/DEBIAN" "$PKG/opt" "$PKG/usr/bin" \
           "$PKG/usr/share/applications" "$PKG/usr/share/metainfo" \
           "$PKG/usr/share/doc/shield-passvault"
cp -a "$BUILD/onedir/shield-passvault" "$PKG/opt/shield-passvault"
ln -s /opt/shield-passvault/shield-passvault "$PKG/usr/bin/shield-passvault"
install -m 644 "$ROOT/packaging/linux/io.github.mubashir1255.ShieldPassVault.desktop" "$PKG/usr/share/applications/"
install -m 644 "$ROOT/packaging/linux/io.github.mubashir1255.ShieldPassVault.metainfo.xml" \
               "$PKG/usr/share/metainfo/"
for icon in "$ROOT"/packaging/linux/icons/*.png; do   # 16.png ... 256.png
  size="$(basename "$icon" .png)"
  install -D -m 644 "$icon" "$PKG/usr/share/icons/hicolor/${size}x${size}/apps/io.github.mubashir1255.ShieldPassVault.png"
done
install -m 644 "$ROOT/LICENSE" "$PKG/usr/share/doc/shield-passvault/copyright"
chmod -R u+rwX,go+rX,go-w "$PKG"

# The package is public, so it carries GitHub's private noreply address, not a
# personal email. Override with MAINT_NAME / MAINT_EMAIL if needed.
MAINT_NAME="${MAINT_NAME:-Mubashir Fayyaz}"
MAINT_EMAIL="${MAINT_EMAIL:-201403236+mubashir1255@users.noreply.github.com}"
SIZE_KB="$(du -sk --exclude=DEBIAN "$PKG" | cut -f1)"
LIBC="$(dpkg-query -W -f='${Version}' libc6 | cut -d- -f1)"
cat > "$PKG/DEBIAN/control" <<CONTROL
Package: shield-passvault
Version: $VERSION
Architecture: $ARCH
Maintainer: $MAINT_NAME <$MAINT_EMAIL>
Installed-Size: $SIZE_KB
Depends: libc6 (>= $LIBC)
Section: utils
Priority: optional
Homepage: https://github.com/mubashir1255/Shield-Pass-Vault
Description: Offline password manager with a built-in authenticator
 Shield PassVault keeps passwords and two-factor (TOTP) keys in one file
 encrypted with AES-256-GCM under a scrypt-derived key. It works fully
 offline and stores nothing outside the user's home folder.
CONTROL
for script in postinst postrm; do
  cat > "$PKG/DEBIAN/$script" <<'HOOK'
#!/bin/sh
set -e
command -v update-desktop-database >/dev/null && update-desktop-database -q /usr/share/applications || true
command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
HOOK
  chmod 755 "$PKG/DEBIAN/$script"
done

DEB="$OUT/shield-passvault_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "$PKG" "$DEB" >/dev/null

# ---- portable single file ---------------------------------------------------
PORTABLE="$OUT/ShieldPassVault-${VERSION}-linux-${MACHINE}"
install -m 755 "$BUILD/onefile/shield-passvault" "$PORTABLE"

echo "Done:"
ls -lh "$DEB" "$PORTABLE"
