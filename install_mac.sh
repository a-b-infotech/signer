#!/bin/bash
set -e

echo "=== Installing A B INFOTECH SIGNER OFFLINE (macOS) ==="

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_BUNDLE="/Applications/Abinfo_Signer_Offline.app"
APP_MACOS_DIR="$APP_BUNDLE/Contents/MacOS"
APP_RES_DIR="$APP_BUNDLE/Contents/Resources"
APP_DRV_DIR="$APP_MACOS_DIR/drivers/macos"

TARGET_USER="${SUDO_USER:-$USER}"
TARGET_GROUP="$(id -gn "$TARGET_USER" 2>/dev/null || echo staff)"
TARGET_UID="$(id -u "$TARGET_USER" 2>/dev/null || id -u)"
TARGET_HOME="$(dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}' || true)"
if [ -z "$TARGET_HOME" ]; then
  TARGET_HOME="$HOME"
fi

# 1. Install Root & Sub-CA Certificates (.p7b PKCS#7 bundle or .cer fallback) to System Keychain
if [ -f "$SCRIPT_DIR/ab_infotech_ca_cert.p7b" ]; then
  echo "Installing Security Certificates (Root & Sub-CA) to System Keychain..."
  TMP_CERT_DIR="$(mktemp -d)"
  PEM_ALL="$TMP_CERT_DIR/all_certs.pem"
  openssl pkcs7 -inform DER -in "$SCRIPT_DIR/ab_infotech_ca_cert.p7b" -print_certs -out "$PEM_ALL" 2>/dev/null || \
    openssl pkcs7 -inform PEM -in "$SCRIPT_DIR/ab_infotech_ca_cert.p7b" -print_certs -out "$PEM_ALL" 2>/dev/null || true
  if [ -s "$PEM_ALL" ]; then
    awk -v outdir="$TMP_CERT_DIR" '
      /-----BEGIN CERTIFICATE-----/{in_c=1; n++; fn=sprintf("%s/ab_infotech_ca_cert_%d.crt", outdir, n)}
      in_c{print > fn}
      /-----END CERTIFICATE-----/{in_c=0; close(fn)}
    ' "$PEM_ALL"
    for crt_f in "$TMP_CERT_DIR"/ab_infotech_ca_cert_*.crt; do
      [ -f "$crt_f" ] || continue
      sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$crt_f" || true
    done
  fi
  rm -rf "$TMP_CERT_DIR"
elif [ -f "$SCRIPT_DIR/ab_infotech_ca_cert.cer" ]; then
  echo "Installing Security Certificate to System Keychain..."
  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$SCRIPT_DIR/ab_infotech_ca_cert.cer" || true
fi

# 2. Copy App to /Applications
if [ -d "$SCRIPT_DIR/Abinfo_Signer_Offline.app" ]; then
  echo "Installing to /Applications..."
  sudo pkill -x "Abinfo_Signer_Offline" 2>/dev/null || true
  sleep 0.4
  sudo rm -rf "$APP_BUNDLE"
  sudo cp -R "$SCRIPT_DIR/Abinfo_Signer_Offline.app" /Applications/
  sudo mkdir -p "$APP_RES_DIR"
  [ -f "$SCRIPT_DIR/version.json" ] && sudo cp -f "$SCRIPT_DIR/version.json" "$APP_RES_DIR/" || true
  [ -f "$SCRIPT_DIR/icon.png" ] && sudo cp -f "$SCRIPT_DIR/icon.png" "$APP_RES_DIR/" || true
fi

# 3. Install real macOS .dylib and OpenSC drivers only (no .dll, no Linux .so, no stub overwrite)
echo "Installing macOS token drivers..."
sudo rm -rf "$APP_MACOS_DIR/drivers/windows" "$APP_MACOS_DIR/drivers/linux" "$APP_MACOS_DIR/drivers/android"
sudo mkdir -p "$APP_DRV_DIR"
sudo mkdir -p "/usr/local/lib"

copy_real_mac_drv() {
  local src_dir="$1"
  for drv_file in "$src_dir"/*.dylib "$src_dir"/opensc-pkcs11.so; do
    [ -f "$drv_file" ] || continue
    local sz
    sz=$(wc -c < "$drv_file" 2>/dev/null || echo 0)
    if [ "$sz" -ge 40000 ]; then
      sudo cp -f "$drv_file" "$APP_DRV_DIR/" 2>/dev/null || true
      sudo cp -n "$drv_file" "/usr/local/lib/" 2>/dev/null || true
    fi
  done
}
if [ -d "$SCRIPT_DIR/drivers/macos" ]; then
  copy_real_mac_drv "$SCRIPT_DIR/drivers/macos"
elif [ -d "$SCRIPT_DIR/drivers" ]; then
  copy_real_mac_drv "$SCRIPT_DIR/drivers"
fi

# Ensure OpenSC PKCS#11 library exists on macOS (supports ePass2003 & standard CCID tokens)
if [ ! -f "/Library/OpenSC/lib/opensc-pkcs11.so" ] && \
   [ ! -f "/opt/homebrew/lib/opensc-pkcs11.so" ] && \
   [ ! -f "/usr/local/lib/opensc-pkcs11.so" ]; then
  if [ "$EUID" -eq 0 ] && [ "$TARGET_USER" != "root" ]; then
    su - "$TARGET_USER" -c "command -v brew >/dev/null 2>&1 && brew install opensc" 2>/dev/null || true
  elif command -v brew >/dev/null 2>&1; then
    brew install opensc 2>/dev/null || true
  fi
fi

# Strip quarantine attributes & ad-hoc sign for Apple Silicon / Gatekeeper
if [ -d "$APP_BUNDLE" ]; then
  sudo xattr -dr com.apple.quarantine "$APP_BUNDLE" 2>/dev/null || true
  sudo xattr -dr com.apple.quarantine "/usr/local/lib"/*.dylib 2>/dev/null || true
  sudo codesign --force --deep --sign - "$APP_BUNDLE" 2>/dev/null || true
fi

# 4. Fix ownership if an earlier sudo run touched ~/.abinfotech_signer, and configure LaunchAgent
if [ -d "$TARGET_HOME/.abinfotech_signer" ]; then
  sudo chown -R "${TARGET_USER}:${TARGET_GROUP}" "$TARGET_HOME/.abinfotech_signer" 2>/dev/null || true
  chmod -R u+rwX "$TARGET_HOME/.abinfotech_signer" 2>/dev/null || true
fi

LAUNCH_AGENTS="$TARGET_HOME/Library/LaunchAgents"
PLIST_PATH="$LAUNCH_AGENTS/in.abinfotech.signer.plist"
mkdir -p "$LAUNCH_AGENTS"
chown "${TARGET_USER}:${TARGET_GROUP}" "$LAUNCH_AGENTS" 2>/dev/null || true
osascript -e 'tell application "System Events" to delete login item "Abinfo_Signer_Offline"' 2>/dev/null || true

cat <<EOF > "$PLIST_PATH"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>in.abinfotech.signer</string>
    <key>ProgramArguments</key>
    <array>
        <string>/Applications/Abinfo_Signer_Offline.app/Contents/MacOS/Abinfo_Signer_Offline</string>
        <string>--background</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
</dict>
</plist>
EOF
chown "${TARGET_USER}:${TARGET_GROUP}" "$PLIST_PATH" 2>/dev/null || true
chmod 644 "$PLIST_PATH"

if [ "$EUID" -eq 0 ] && [ "$TARGET_USER" != "root" ]; then
  su - "$TARGET_USER" -c "launchctl bootout 'gui/${TARGET_UID}' '$PLIST_PATH' 2>/dev/null || launchctl unload '$PLIST_PATH' 2>/dev/null || true"
  su - "$TARGET_USER" -c "launchctl bootstrap 'gui/${TARGET_UID}' '$PLIST_PATH' 2>/dev/null || launchctl load -w '$PLIST_PATH' 2>/dev/null || true"
else
  launchctl bootout "gui/${TARGET_UID}" "$PLIST_PATH" 2>/dev/null || launchctl unload "$PLIST_PATH" 2>/dev/null || true
  launchctl bootstrap "gui/${TARGET_UID}" "$PLIST_PATH" 2>/dev/null || launchctl load -w "$PLIST_PATH" 2>/dev/null || true
fi

# 5. Verify smoke test with isolated temp HOME (never touch user ~/.abinfotech_signer as root)
SMOKE_HOME="$(mktemp -d)"
if HOME="$SMOKE_HOME" "$APP_MACOS_DIR/Abinfo_Signer_Offline" --smoke-test; then
  echo "✓ Self-test passed (App & Local API Server OK)"
else
  echo "⚠ Warning: Self-test failed. Run '$APP_MACOS_DIR/Abinfo_Signer_Offline --smoke-test' to inspect errors."
fi
rm -rf "$SMOKE_HOME"

echo "✓ A B INFOTECH SIGNER OFFLINE (macOS) installed successfully!"
echo "You can open it from /Applications or Launchpad."
