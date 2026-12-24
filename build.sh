#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
BUILD="$ROOT/build"
OUT_APK="${OUT_APK:-$ROOT/dist/Locket_Gold_LSPosed_v1.0.0.apk}"

if [ -z "${JAVA_HOME:-}" ] && [ -d "/opt/homebrew/opt/openjdk" ]; then
    export JAVA_HOME="/opt/homebrew/opt/openjdk"
fi
if [ -n "${JAVA_HOME:-}" ]; then
    export PATH="$JAVA_HOME/bin:$PATH"
fi

SDK_ROOT="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}}"
BT_DIR=$(ls -d "$SDK_ROOT/build-tools/"* | sort -V | tail -n 1)
AAPT2="$BT_DIR/aapt2"
D8="$BT_DIR/d8"
ZIPALIGN="$BT_DIR/zipalign"
APKSIGNER="$BT_DIR/apksigner"

FRAMEWORK_APK="${FRAMEWORK_APK:-$HOME/Library/apktool/framework/1.apk}"
if [ ! -f "$FRAMEWORK_APK" ]; then
    FRAMEWORK_APK="$HOME/.local/share/apktool/framework/1.apk"
fi

rm -rf "$BUILD"
mkdir -p "$BUILD/stubs_cls" "$BUILD/app_cls" "$BUILD/res_flat" "$BUILD/dex" "$(dirname "$OUT_APK")"

# 1. Compile compileOnly stubs
javac --release 8 -d "$BUILD/stubs_cls" $(find "$ROOT/stubs" -name "*.java")

# 2. Compile module sources against stubs
javac --release 8 -cp "$BUILD/stubs_cls" -d "$BUILD/app_cls" $(find "$ROOT/src" -name "*.java")

# 3. Convert only module classes to classes.dex
"$D8" --min-api 26 --output "$BUILD/dex" $(find "$BUILD/app_cls" -name "*.class")

# 4. Link resources, AndroidManifest.xml, and assets/xposed_init
"$AAPT2" compile --dir "$ROOT/res" -o "$BUILD/res_flat/res.zip"
"$AAPT2" link \
    -I "$FRAMEWORK_APK" \
    --manifest "$ROOT/AndroidManifest.xml" \
    -A "$ROOT/assets" \
    -o "$BUILD/unsigned.apk" \
    "$BUILD/res_flat/res.zip"

# 5. Add classes.dex to APK
(cd "$BUILD/dex" && zip -q "$BUILD/unsigned.apk" classes.dex)

# 6. Align (16 KB) & sign (v2+v3)
"$ZIPALIGN" -P 16 -f 4 "$BUILD/unsigned.apk" "$BUILD/aligned.apk"

if [ -n "${KEYSTORE_PATH:-}" ]; then
    KS="$KEYSTORE_PATH"
    KS_PASS="${KEYSTORE_PASS:?Set KEYSTORE_PASS when KEYSTORE_PATH is set}"
    KS_ALIAS="${KEY_ALIAS:?Set KEY_ALIAS when KEYSTORE_PATH is set}"
    K_PASS="${KEY_PASS:-$KS_PASS}"
else
    KS="$BUILD/debug.keystore"
    KS_PASS="android"
    KS_ALIAS="androiddebugkey"
    K_PASS="android"
    keytool -genkeypair -noprompt \
        -keystore "$KS" -storetype PKCS12 -storepass "$KS_PASS" \
        -alias "$KS_ALIAS" -keypass "$K_PASS" \
        -keyalg RSA -keysize 2048 -validity 10000 \
        -dname "CN=Heavietnam Debug, O=Heavietnam, C=VN" >/dev/null 2>&1
fi

"$APKSIGNER" sign \
    --ks "$KS" \
    --ks-pass "pass:$KS_PASS" \
    --ks-key-alias "$KS_ALIAS" \
    --key-pass "pass:$K_PASS" \
    --v2-signing-enabled true \
    --v3-signing-enabled true \
    --out "$OUT_APK" \
    "$BUILD/aligned.apk"

"$ZIPALIGN" -c -P 16 4 "$OUT_APK"
"$APKSIGNER" verify --min-sdk-version 26 --verbose --print-certs "$OUT_APK"
ls -lh "$OUT_APK"
