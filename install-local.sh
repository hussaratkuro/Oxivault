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

echo "Installed $name in $HOME/.local/bin (rofi lists it as \"Oxivault\")"
