#!/usr/bin/env bash
# Download the Java tools the unlock pipeline uses into tools/lib/.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)/lib"
mkdir -p "$DIR"
curl -fL --retry 3 -o "$DIR/apktool.jar" "https://github.com/iBotPeaches/Apktool/releases/download/v2.9.3/apktool_2.9.3.jar"
curl -fL --retry 3 -o "$DIR/smali.jar" "https://github.com/baksmali/smali/releases/download/3.0.10/smali-3.0.10-fat.jar"
curl -fL --retry 3 -o "$DIR/uber-apk-signer.jar" "https://github.com/patrickfav/uber-apk-signer/releases/download/v1.3.0/uber-apk-signer-1.3.0.jar"
ls -la "$DIR"
