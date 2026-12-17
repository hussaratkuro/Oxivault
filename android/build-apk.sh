#!/usr/bin/env bash
# Builds the phone app into dist/oxivault.apk. Needs a JDK (17 to 24) and the
# Android SDK; says exactly what to install when one is missing.
set -euo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$here"
missing=()

# A JDK (with javac), not only a Java runtime; the Android plugin doesn't run
# on the newest ones yet.
jdk=""
for d in "${JAVA_HOME:-}" /usr/lib/jvm/java-21-openjdk /usr/lib/jvm/java-17-openjdk /usr/lib/jvm/*; do
  [ -n "$d" ] && [ -x "$d/bin/javac" ] || continue
  v="$("$d/bin/javac" -version 2>&1 | sed -n 's/^javac \([0-9]*\).*/\1/p')"
  if [ -n "$v" ] && [ "$v" -ge 17 ] && [ "$v" -le 24 ]; then
    jdk="$d"
    break
  fi
done
[ -n "$jdk" ] || missing+=("A JDK, version 21:
    sudo pacman -S jdk21-openjdk")

sdk=""
for d in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Android/Sdk" /opt/android-sdk; do
  [ -n "$d" ] && [ -d "$d" ] || continue
  sdk="$d"
  break
done
if [ -z "$sdk" ] || [ ! -f "$sdk/platforms/android-36/android.jar" ] || [ ! -d "$sdk/build-tools/35.0.0" ]; then
  missing+=("The Android SDK with platform 36 and build tools 35.0.0, in ~/Android/Sdk:
    1. Download \"Command line tools only\" for Linux from https://developer.android.com/studio#command-line-tools-only
    2. mkdir -p ~/Android/Sdk/cmdline-tools
       unzip -d ~/Android/Sdk/cmdline-tools ~/Downloads/commandlinetools-linux-*_latest.zip
       mv ~/Android/Sdk/cmdline-tools/cmdline-tools ~/Android/Sdk/cmdline-tools/latest
    3. ~/Android/Sdk/cmdline-tools/latest/bin/sdkmanager \"platform-tools\" \"platforms;android-36\" \"build-tools;35.0.0\"
       (it shows Google's licence for you to accept)")
fi

if [ "${#missing[@]}" -gt 0 ]; then
  echo "The phone app can't be built yet. Missing:" >&2
  for m in "${missing[@]}"; do
    printf '\n  - %s\n' "$m" >&2
  done
  exit 1
fi

export JAVA_HOME="$jdk" ANDROID_HOME="$sdk"
unset ANDROID_SDK_ROOT

# The signing key is made once. Keep the file: an app signed with another key
# doesn't install over this one, and the vault would have to be set up on the phone again.
if [ ! -f oxivault.keystore ]; then
  (umask 077; head -c 24 /dev/urandom | base64 | tr -d '/+=' > keystore.pass)
  "$JAVA_HOME/bin/keytool" -genkeypair -alias oxivault -keyalg EC -groupname secp256r1 -sigalg SHA256withECDSA \
    -validity 20000 -dname CN=Oxivault -storetype PKCS12 -keystore oxivault.keystore -storepass "$(cat keystore.pass)"
  chmod 600 oxivault.keystore
fi

./gradlew --console=plain -q assembleDebug
install -Dm644 app/build/outputs/apk/debug/app-debug.apk ../dist/oxivault.apk
echo "Built $(cd .. && pwd)/dist/oxivault.apk"
