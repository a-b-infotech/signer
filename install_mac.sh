#!/bin/bash
set -e

echo "=== Installing A B INFOTECH SIGNER OFFLINE (macOS) ==="

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_BUNDLE="/Applications/Abinfo_Signer_Offline.app"
APP_MACOS_DIR="$APP_BUNDLE/Contents/MacOS"
APP_DRV_DIR="$APP_MACOS_DIR/drivers/macos"

# 1. Install Root Certificate to System Keychain
if [ -f "$SCRIPT_DIR/ab_infotech_ca_cert.cer" ]; then
  echo "Installing Security Certificate to System Keychain..."
  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$SCRIPT_DIR/ab_infotech_ca_cert.cer" || true
fi

# 2. Copy App to /Applications
if [ -d "$SCRIPT_DIR/Abinfo_Signer_Offline.app" ]; then
  echo "Installing to /Applications..."
  sudo pkill -f "Abinfo_Signer_Offline" 2>/dev/null || true
  sudo rm -rf "$APP_BUNDLE"
  sudo cp -R "$SCRIPT_DIR/Abinfo_Signer_Offline.app" /Applications/
  [ -f "$SCRIPT_DIR/version.json" ] && sudo cp -f "$SCRIPT_DIR/version.json" "$APP_MACOS_DIR/" || true
  [ -f "$SCRIPT_DIR/icon.png" ] && sudo cp -f "$SCRIPT_DIR/icon.png" "$APP_MACOS_DIR/" || true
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

# Strip quarantine attributes & ad-hoc sign for Apple Silicon / Gatekeeper
if [ -d "$APP_BUNDLE" ]; then
  sudo xattr -dr com.apple.quarantine "$APP_BUNDLE" 2>/dev/null || true
  sudo xattr -dr com.apple.quarantine "/usr/local/lib"/*.dylib 2>/dev/null || true
  sudo codesign --force --deep --sign - "$APP_BUNDLE" 2>/dev/null || true
fi

# 4. Configure LaunchAgent so macOS automatically starts in menu bar tray (--background) on login
LAUNCH_AGENTS="$HOME/Library/LaunchAgents"
PLIST_PATH="$LAUNCH_AGENTS/in.abinfotech.signer.plist"
mkdir -p "$LAUNCH_AGENTS"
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

launchctl unload "$PLIST_PATH" 2>/dev/null || true
launchctl load -w "$PLIST_PATH" 2>/dev/null || true

# 5. Verify smoke test
if "$APP_MACOS_DIR/Abinfo_Signer_Offline" --smoke-test 2>/dev/null; then
  echo "✓ Self-test passed (App & Local API Server OK)"
fi

echo "✓ A B INFOTECH SIGNER OFFLINE (macOS) installed successfully!"
echo "You can open it from /Applications or Launchpad."
