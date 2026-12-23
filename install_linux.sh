#!/bin/bash
set -e

echo "=== Installing A B INFOTECH SIGNER OFFLINE (Linux) ==="

if [ "$EUID" -ne 0 ]; then
  echo "Please run as root or with sudo: sudo ./install.sh"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="/opt/abinfo-signer"
TARGET_USER="${SUDO_USER:-$USER}"
TARGET_GROUP="$(id -gn "$TARGET_USER" 2>/dev/null || echo "$TARGET_USER")"
SUDO_USER_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
if [ -z "$SUDO_USER_HOME" ]; then
  SUDO_USER_HOME="$(eval echo ~"$TARGET_USER")"
fi

# 0. Ensure required Smart Card (PC/SC) & tray runtime dependencies are installed & active
echo "Checking Smart Card (pcscd / libpcsclite / OpenSC) system packages..."
if command -v apt-get >/dev/null 2>&1; then
  apt-get update -qq || true
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq pcscd libpcsclite1 libccid opensc opensc-pkcs11 p11-kit usbutils libnss3-tools openssl libayatana-appindicator3-1 gir1.2-ayatanaappindicator3-0.1 2>/dev/null || \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq pcscd libpcsclite1 libccid opensc opensc-pkcs11 usbutils openssl 2>/dev/null || \
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq pcscd libpcsclite1 libccid opensc openssl 2>/dev/null || true
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y -q pcsc-lite pcsc-lite-libs pcsc-lite-ccid opensc usbutils openssl nss-tools 2>/dev/null || true
elif command -v pacman >/dev/null 2>&1; then
  pacman -Sy --noconfirm --needed pcsclite ccid opensc usbutils openssl nss 2>/dev/null || true
fi

if command -v systemctl >/dev/null 2>&1; then
  systemctl enable --now pcscd.socket 2>/dev/null || true
  systemctl enable --now pcscd.service 2>/dev/null || systemctl restart pcscd 2>/dev/null || true
elif command -v service >/dev/null 2>&1; then
  service pcscd start 2>/dev/null || true
fi

# Allow active desktop users non-root access to pcscd smart card readers/tokens
if [ -d "/etc/polkit-1/rules.d" ]; then
  cat <<'EOF' > /etc/polkit-1/rules.d/99-abinfo-pcscd.rules
polkit.addRule(function(action, subject) {
    if ((action.id == "org.debian.pcsc-lite.access_pcsc" ||
         action.id == "org.debian.pcsc-lite.access_card") &&
        (subject.local || subject.active || subject.isInGroup("plugdev") || subject.isInGroup("scard"))) {
        return polkit.Result.YES;
    }
});
EOF
  chmod 644 /etc/polkit-1/rules.d/99-abinfo-pcscd.rules 2>/dev/null || true
fi

# 1. Stop any running instance and install Application Binary & Assets
pkill -x "Abinfo_Signer_Offline" 2>/dev/null || true
sleep 0.4
mkdir -p "$APP_DIR"
if [ -f "$SCRIPT_DIR/Abinfo_Signer_Offline" ]; then
  cp -f "$SCRIPT_DIR/Abinfo_Signer_Offline" "$APP_DIR/"
elif [ -f "$SCRIPT_DIR/../Abinfo_Signer_Offline" ]; then
  cp -f "$SCRIPT_DIR/../Abinfo_Signer_Offline" "$APP_DIR/"
else
  echo "Error: Abinfo_Signer_Offline binary not found next to install.sh"
  exit 1
fi
chmod 755 "$APP_DIR/Abinfo_Signer_Offline"

for f in ab_infotech_ca_cert.cer version.json; do
  [ -f "$SCRIPT_DIR/$f" ] && cp -f "$SCRIPT_DIR/$f" "$APP_DIR/" || true
done
if [ -f "$SCRIPT_DIR/icon.png" ]; then
  cp -f "$SCRIPT_DIR/icon.png" "$APP_DIR/icon.png"
elif [ -f "$SCRIPT_DIR/app_icon.png" ]; then
  cp -f "$SCRIPT_DIR/app_icon.png" "$APP_DIR/icon.png"
fi

# 2. Clean any legacy linker override and install valid Linux .so drivers only
rm -rf "$APP_DIR/drivers/windows" "$APP_DIR/drivers/macos" "$APP_DIR/drivers/android"
if [ -f /etc/ld.so.conf.d/abinfo-signer.conf ]; then
  rm -f /etc/ld.so.conf.d/abinfo-signer.conf
  ldconfig 2>/dev/null || true
fi

mkdir -p "$APP_DIR/drivers/linux"
copy_real_so() {
  local src_dir="$1"
  for so_file in "$src_dir"/*.so; do
    [ -f "$so_file" ] || continue
    local sz
    sz=$(wc -c < "$so_file" 2>/dev/null || echo 0)
    if [ "$sz" -ge 8192 ]; then
      cp -f "$so_file" "$APP_DIR/drivers/linux/" 2>/dev/null || true
    fi
  done
}
if [ -d "$SCRIPT_DIR/drivers/linux" ]; then
  copy_real_so "$SCRIPT_DIR/drivers/linux"
elif [ -d "$SCRIPT_DIR/drivers" ]; then
  copy_real_so "$SCRIPT_DIR/drivers"
fi
chmod -R a+rX "$APP_DIR"

# 3. Install CA Root Certificate (convert DER .cer to PEM .crt for Linux trust stores)
echo "Installing Security Certificate to System Trust Store..."
if [ -f "$APP_DIR/ab_infotech_ca_cert.cer" ]; then
  PEM_TMP="/tmp/ab_infotech_ca_cert.pem.crt"
  if grep -q "BEGIN CERTIFICATE" "$APP_DIR/ab_infotech_ca_cert.cer" 2>/dev/null; then
    cp -f "$APP_DIR/ab_infotech_ca_cert.cer" "$PEM_TMP"
  elif command -v openssl >/dev/null 2>&1; then
    openssl x509 -inform DER -in "$APP_DIR/ab_infotech_ca_cert.cer" -out "$PEM_TMP" 2>/dev/null || cp -f "$APP_DIR/ab_infotech_ca_cert.cer" "$PEM_TMP"
  else
    cp -f "$APP_DIR/ab_infotech_ca_cert.cer" "$PEM_TMP"
  fi

  if [ -d "/usr/local/share/ca-certificates" ]; then
    cp -f "$PEM_TMP" /usr/local/share/ca-certificates/ab_infotech_ca_cert.crt 2>/dev/null || true
    update-ca-certificates || true
  elif [ -d "/etc/pki/ca-trust/source/anchors" ]; then
    cp -f "$PEM_TMP" /etc/pki/ca-trust/source/anchors/ab_infotech_ca_cert.crt 2>/dev/null || true
    update-ca-trust || true
  fi

  if command -v certutil >/dev/null 2>&1 && [ -d "$SUDO_USER_HOME/.pki/nssdb" ]; then
    su - "$TARGET_USER" -c "certutil -d sql:$SUDO_USER_HOME/.pki/nssdb -A -t 'C,,' -n 'ABInfotechCA' -i '$PEM_TMP'" 2>/dev/null || true
  fi
  rm -f "$PEM_TMP"
fi

# 4. Create CLI Symlink
ln -sf "$APP_DIR/Abinfo_Signer_Offline" /usr/local/bin/abinfo-signer

# 5. Create Desktop Launcher
cat <<EOF > /usr/share/applications/abinfo-signer.desktop
[Desktop Entry]
Name=A B INFOTECH SIGNER OFFLINE
Comment=Offline PDF Digital Signer with USB Token & Certificate Support
Exec=/opt/abinfo-signer/Abinfo_Signer_Offline
Icon=/opt/abinfo-signer/icon.png
Terminal=false
Type=Application
Categories=Office;Utility;
StartupNotify=true
EOF
chmod 644 /usr/share/applications/abinfo-signer.desktop
update-desktop-database /usr/share/applications 2>/dev/null || true

# 6. Copy to user Desktop if directory exists
if [ -d "$SUDO_USER_HOME/Desktop" ]; then
  cp -f /usr/share/applications/abinfo-signer.desktop "$SUDO_USER_HOME/Desktop/"
  chown "${TARGET_USER}:${TARGET_GROUP}" "$SUDO_USER_HOME/Desktop/abinfo-signer.desktop" || true
  chmod +x "$SUDO_USER_HOME/Desktop/abinfo-signer.desktop" || true
  if command -v gio >/dev/null 2>&1 && [ -n "${SUDO_USER:-}" ]; then
    su - "$TARGET_USER" -c "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u $TARGET_USER)/bus gio set '$SUDO_USER_HOME/Desktop/abinfo-signer.desktop' metadata::trusted true" 2>/dev/null || true
  fi
fi

# 7. Autostart in background tray on login
AUTOSTART_DIR="$SUDO_USER_HOME/.config/autostart"
mkdir -p "$AUTOSTART_DIR"
cat <<EOF > "$AUTOSTART_DIR/abinfo-signer.desktop"
[Desktop Entry]
Name=A B INFOTECH SIGNER OFFLINE
Comment=Background Local API & Tray Service
Exec=/opt/abinfo-signer/Abinfo_Signer_Offline --background
Icon=/opt/abinfo-signer/icon.png
Terminal=false
Type=Application
X-GNOME-Autostart-enabled=true
EOF
chown -R "${TARGET_USER}:${TARGET_GROUP}" "$SUDO_USER_HOME/.config/autostart" || true

# Fix ownership if an earlier root/sudo run created ~/.abinfotech_signer as root
if [ -d "$SUDO_USER_HOME/.abinfotech_signer" ]; then
  chown -R "${TARGET_USER}:${TARGET_GROUP}" "$SUDO_USER_HOME/.abinfotech_signer" 2>/dev/null || true
  chmod -R u+rwX "$SUDO_USER_HOME/.abinfotech_signer" 2>/dev/null || true
fi

# 8. Verify installation smoke test using an isolated temp HOME (never create root-owned user config)
SMOKE_HOME="$(mktemp -d)"
if HOME="$SMOKE_HOME" "$APP_DIR/Abinfo_Signer_Offline" --smoke-test; then
  echo "✓ Self-test passed (Binary & Local API Server OK)"
else
  echo "⚠ Warning: Self-test failed. Run '$APP_DIR/Abinfo_Signer_Offline --smoke-test' to inspect errors."
fi
rm -rf "$SMOKE_HOME"

# 9. Start background API server / tray immediately for the desktop user
if [ -n "$TARGET_USER" ] && [ "$TARGET_USER" != "root" ]; then
  TARGET_UID="$(id -u "$TARGET_USER" 2>/dev/null || echo 1000)"
  USER_RUNTIME_DIR="/run/user/${TARGET_UID}"
  DETECTED_DISPLAY="${DISPLAY:-}"
  DETECTED_WAYLAND="${WAYLAND_DISPLAY:-}"
  DETECTED_XAUTH="${XAUTHORITY:-$SUDO_USER_HOME/.Xauthority}"
  for env_f in /proc/[0-9]*/environ; do
    [ -r "$env_f" ] || continue
    owner_uid="$(stat -c '%u' "$env_f" 2>/dev/null || true)"
    [ "$owner_uid" = "$TARGET_UID" ] || continue
    proc_env="$(tr '\0' '\n' < "$env_f" 2>/dev/null || true)"
    if [ -z "$DETECTED_DISPLAY" ]; then
      DETECTED_DISPLAY="$(echo "$proc_env" | awk -F= '/^DISPLAY=/{print $2; exit}')"
    fi
    if [ -z "$DETECTED_WAYLAND" ]; then
      DETECTED_WAYLAND="$(echo "$proc_env" | awk -F= '/^WAYLAND_DISPLAY=/{print $2; exit}')"
    fi
    p_xauth="$(echo "$proc_env" | awk -F= '/^XAUTHORITY=/{print $2; exit}')"
    [ -n "$p_xauth" ] && DETECTED_XAUTH="$p_xauth"
    [ -n "$DETECTED_DISPLAY" ] && break
  done
  [ -z "$DETECTED_DISPLAY" ] && DETECTED_DISPLAY=":0"
  DBUS_ARG=""
  [ -S "$USER_RUNTIME_DIR/bus" ] && DBUS_ARG="DBUS_SESSION_BUS_ADDRESS=unix:path=$USER_RUNTIME_DIR/bus"

  su -s /bin/bash "$TARGET_USER" -c "nohup env HOME='$SUDO_USER_HOME' XDG_RUNTIME_DIR='$USER_RUNTIME_DIR' DISPLAY='$DETECTED_DISPLAY' WAYLAND_DISPLAY='$DETECTED_WAYLAND' XAUTHORITY='$DETECTED_XAUTH' $DBUS_ARG '$APP_DIR/Abinfo_Signer_Offline' --background >/dev/null 2>&1 &" || true

  for _i in 1 2 3 4 5 6 7 8; do
    if python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/api/health', timeout=1)" 2>/dev/null; then
      echo "✓ Background Local API Server is live at http://127.0.0.1:5000"
      break
    fi
    sleep 0.5
  done
fi

echo "✓ A B INFOTECH SIGNER OFFLINE (Linux) installed successfully!"
echo "Launch from Applications menu or run 'abinfo-signer' in terminal."
