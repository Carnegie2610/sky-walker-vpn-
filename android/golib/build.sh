#!/usr/bin/env bash
# Builds the app's Go engine into android/app/libs/skywalker-go.aar.
#
# Needs: Go (gomobile pulls the Go version it needs via GOTOOLCHAIN=auto),
#        gomobile + gobind:  go install golang.org/x/mobile/cmd/gomobile@latest
#                            go install golang.org/x/mobile/cmd/gobind@latest
#        a JDK (JAVA_HOME; defaults to Android Studio's /opt/android-studio/jbr),
#        Android SDK + NDK (ANDROID_HOME, default ~/Android/Sdk; NDK from Android Studio's SDK Manager)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/../app/libs/skywalker-go.aar"
export ANDROID_HOME="${ANDROID_HOME:-$HOME/Android/Sdk}"
if [ -z "${ANDROID_NDK_HOME:-}" ]; then
    ANDROID_NDK_HOME="$(ls -d "$ANDROID_HOME"/ndk/* 2>/dev/null | sort -V | tail -1)"
    export ANDROID_NDK_HOME
fi
[ -d "$ANDROID_NDK_HOME" ] || { echo "no Android NDK found under $ANDROID_HOME/ndk" >&2; exit 1; }
# gomobile compiles the Java bindings with javac: use Android Studio's JDK if none is set.
if [ -z "${JAVA_HOME:-}" ] && [ -d /opt/android-studio/jbr ]; then export JAVA_HOME=/opt/android-studio/jbr; fi
[ -n "${JAVA_HOME:-}" ] && PATH="$JAVA_HOME/bin:$PATH"
command -v javac >/dev/null || { echo "javac not found: set JAVA_HOME to a JDK" >&2; exit 1; }
export GOTOOLCHAIN="${GOTOOLCHAIN:-auto}"
command -v gomobile >/dev/null || PATH="$(go env GOPATH)/bin:$PATH"

cd "$HERE"
go get golang.org/x/mobile/bind
mkdir -p "$(dirname "$OUT")"
# minSdk 24 like the app; arm64 + arm32 phones, x86_64 for emulators.
gomobile bind -v -trimpath -ldflags='-s -w' \
    -target=android/arm64,android/arm,android/amd64 -androidapi 24 \
    -javapkg com.skywalker.go -o "$OUT" ./skywalkergo
rm -f "${OUT%.aar}-sources.jar"
echo "built $OUT"
