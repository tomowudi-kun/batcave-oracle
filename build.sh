#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
test -n "$sdk"
bt="$sdk/build-tools/35.0.0"
platform="$sdk/platforms/android-35/android.jar"
test -f "$platform"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/classes" "$work/dex"
java src/Filter.java
javac --release 8 -d "$work/classes" src/Vault.java test/Test.java
java -cp "$work/classes" app.batcave.pocket.Test
rm "$work/classes/app/batcave/pocket/Test.class"
javac -encoding UTF-8 --release 8 -classpath "$platform" -d "$work/classes" src/*.java
jar cf "$work/classes.jar" -C "$work/classes" .
"$bt/d8" --min-api 30 --lib "$platform" --output "$work/dex" "$work/classes.jar"
"$bt/aapt2" link -I "$platform" --manifest AndroidManifest.xml -o "$work/base.apk"
(cd "$work/dex" && zip -q "$work/base.apk" classes.dex)
"$bt/zipalign" -f 4 "$work/base.apk" "$work/aligned.apk"
export PASSKEY=$(openssl rand -hex 24)
keytool -genkeypair -keystore "$work/lab.p12" -storepass:env PASSKEY -keypass:env PASSKEY -alias local -dname "CN=Pocket Test" -keyalg RSA -keysize 3072 -validity 3650
"$bt/apksigner" sign --ks "$work/lab.p12" --ks-pass env:PASSKEY --out Batcave-Pocket.apk "$work/aligned.apk"
"$bt/apksigner" verify --verbose --print-certs Batcave-Pocket.apk
"$bt/aapt" dump permissions Batcave-Pocket.apk
sha256sum Batcave-Pocket.apk > SHA256SUMS
cat SHA256SUMS
