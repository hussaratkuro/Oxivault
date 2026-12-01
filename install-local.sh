#!/usr/bin/env bash
# Builds Oxivault and installs it for this user so it shows up in rofi (and
# every other app launcher). Also links `hyprvault` to it, the name Oxitrunk
# asks for its SVN passwords, unless something else already has that name.
set -euo pipefail

project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$project_dir"
name="$(sed -n 's/^name *= *"\(.*\)"/\1/p' Cargo.toml | head -1)"
export PATH="$HOME/.cargo/bin:$PATH"

cargo build --release
install -Dm755 "target/release/$name" "$HOME/.local/bin/$name"
install -Dm644 oxivault.png "$HOME/.local/share/icons/$name/$name.png"
if [ ! -e "$HOME/.local/bin/hyprvault" ] || [ -L "$HOME/.local/bin/hyprvault" ]; then
  ln -sfn "$HOME/.local/bin/$name" "$HOME/.local/bin/hyprvault"
fi
mkdir -p "$HOME/.local/share/applications"
cat > "$HOME/.local/share/applications/$name.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=Oxivault
GenericName=Password manager
Comment=Bitwarden-style password vault with two-step codes
Exec=$HOME/.local/bin/$name
TryExec=$HOME/.local/bin/$name
Icon=$HOME/.local/share/icons/$name/$name.png
Terminal=false
Categories=Utility;Security;
Keywords=password;vault;bitwarden;totp;2fa;
StartupNotify=true
StartupWMClass=$name
DESKTOP

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$HOME/.local/share/applications"
fi

# The browser add-on: its folder, and the note telling Chromium-family
# browsers (Vivaldi, Chromium, Chrome, Brave, Edge) which helper it may start.
extension_dir="$HOME/.local/share/$name/browser-extension"
mkdir -p "$extension_dir"
cp -r browser/. "$extension_dir/"
extension_id="$(sed -n 's/.*EXTENSION_ID: &str = "\(.*\)";/\1/p' src/browser.rs)"
for browser_dir in vivaldi chromium google-chrome BraveSoftware/Brave-Browser microsoft-edge; do
  config="$HOME/.config/$browser_dir"
  [ -d "$config" ] || continue
  mkdir -p "$config/NativeMessagingHosts"
  cat > "$config/NativeMessagingHosts/com.oxivault.browser.json" <<HOST
{
  "name": "com.oxivault.browser",
  "description": "Oxivault",
  "path": "$HOME/.local/bin/$name",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://$extension_id/"]
}
HOST
done
echo "Browser add-on: open your browser's extensions page, turn on developer mode,"
echo "choose \"Load unpacked\" and pick $extension_dir"

echo "Installed $name in $HOME/.local/bin (rofi lists it as \"Oxivault\")"
