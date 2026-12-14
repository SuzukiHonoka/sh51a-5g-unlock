#!/usr/bin/env bash
# apply_carrier_config.sh — apply or clear persistent Android 12 CarrierConfig
# overrides on SH-51A (VoNR via carrier_nr_availabilities=[1,2], GrapheneOS SUPL,
# and GNSS LPP=3) without touching any read-only partition.
#
# Usage:
#   ./scripts/apply_carrier_config.sh build
#   ./scripts/apply_carrier_config.sh apply [--sub-id N] [--supl-host HOST] [--supl-port PORT] [--lpp 3] [--no-supl] [--no-vonr]
#   ./scripts/apply_carrier_config.sh status
#   ./scripts/apply_carrier_config.sh clear [--sub-id N]
#
# Environment overrides:
#   ADB="adb"                    custom adb binary or "adb -s <serial>"
#   SU_CMD="/data/local/tmp/su -c"
#   CTXRUN="/data/local/tmp/ctxrun"
#   JAVA_HOME=/path/to/jdk
#   D8=/path/to/d8

set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
SRC="$HERE/src/CarrierConfigOverride.java"
BUILD="$HERE/build"
JAR="$BUILD/carrier_config_override.jar"
DEX="$BUILD/CarrierConfigOverride.dex"
DEV_DEX="/data/local/tmp/carrier_config_override.dex"

find_adb() {
  if [ -n "${ADB:-}" ]; then echo "$ADB"; return 0; fi
  if command -v adb >/dev/null 2>&1; then command -v adb; return 0; fi
  for p in "$HOME/Library/Android/sdk/platform-tools/adb" /opt/homebrew/bin/adb /usr/local/bin/adb; do
    [ -x "$p" ] && { echo "$p"; return 0; }
  done
  echo "Error: adb not found (set ADB=/path/to/adb)." >&2
  exit 1
}

find_jdk() {
  local c
  for c in "${JAVA_HOME:-}" /opt/homebrew/opt/openjdk@21 /opt/homebrew/opt/openjdk@25 /opt/homebrew/opt/openjdk; do
    [ -n "$c" ] && [ -x "$c/bin/javac" ] && { echo "$c"; return 0; }
  done
  if command -v javac >/dev/null 2>&1 && javac -version >/dev/null 2>&1; then
    dirname "$(dirname "$(command -v javac)")"
    return 0
  fi
  echo "Error: javac not found (set JAVA_HOME)." >&2
  exit 1
}

find_d8() {
  if [ -n "${D8:-}" ] && [ -x "$D8" ]; then echo "$D8"; return 0; fi
  local sdk c
  for sdk in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Library/Android/sdk"; do
    [ -n "$sdk" ] || continue
    c=$(ls -1d "$sdk"/build-tools/*/d8 2>/dev/null | sort -V | tail -1 || true)
    [ -n "$c" ] && [ -x "$c" ] && { echo "$c"; return 0; }
  done
  echo "Error: d8 not found (set D8=/path/to/d8 or ANDROID_HOME)." >&2
  exit 1
}

do_build() {
  local jdk d8
  jdk=$(find_jdk)
  d8=$(find_d8)
  rm -rf "$BUILD"
  mkdir -p "$BUILD/classes"
  "$jdk/bin/javac" --release 11 -Xlint:-options -d "$BUILD/classes" "$SRC"
  "$jdk/bin/jar" cf "$JAR" -C "$BUILD/classes" .
  JAVA_HOME="$jdk" "$d8" --min-api 30 --output "$BUILD" "$JAR"
  mv "$BUILD/classes.dex" "$DEX"
  rm -rf "$BUILD/classes" "$JAR"
  echo "[+] Built $DEX ($(wc -c < "$DEX" | tr -d ' ') bytes)"
}

detect_sub_id() {
  local adb_bin="$1" sid
  sid=$("$adb_bin" shell 'dumpsys isub 2>/dev/null' | sed -n 's/.*defaultSubId=\([0-9][0-9]*\).*/\1/p' | head -n 1 || true)
  if [ -z "$sid" ]; then
    sid=$("$adb_bin" shell 'dumpsys telephony.registry 2>/dev/null' | sed -n 's/.*subId=\([0-9][0-9]*\).*/\1/p' | head -n 1 || true)
  fi
  if [ -z "$sid" ]; then
    echo "Error: could not auto-detect active subId; pass --sub-id <id>." >&2
    exit 1
  fi
  echo "$sid"
}

run_on_device() {
  local adb_bin="$1"
  shift
  [ -f "$DEX" ] || do_build

  local su_cmd="${SU_CMD:-}"
  if [ -z "$su_cmd" ]; then
    if "$adb_bin" shell 'su -c id' >/dev/null 2>&1; then
      su_cmd="su -c"
    elif "$adb_bin" shell '/data/local/tmp/su -c id' >/dev/null 2>&1; then
      su_cmd="/data/local/tmp/su -c"
    else
      echo "Error: no active root channel found (start /data/local/tmp/root.sh -d or Magisk first)." >&2
      exit 1
    fi
  fi

  local ctxrun="${CTXRUN:-/data/local/tmp/ctxrun}"
  local prefix=""
  if "$adb_bin" shell "[ -x '$ctxrun' ]" >/dev/null 2>&1; then
    prefix="$ctxrun u:r:shell:s0 "
  fi

  "$adb_bin" push "$DEX" "$DEV_DEX" >/dev/null
  "$adb_bin" shell "chmod 644 $DEV_DEX"
  trap '"$adb_bin" shell "rm -f $DEV_DEX" >/dev/null 2>&1 || true' EXIT

  local qargs=""
  for a in "$@"; do
    qargs+=" $(printf '%q' "$a")"
  done
  "$adb_bin" shell "$su_cmd \"${prefix}/system/bin/env CLASSPATH=$DEV_DEX /system/bin/app_process64 /system/bin CarrierConfigOverride${qargs}\""
}

do_status() {
  local adb_bin
  adb_bin=$(find_adb)
  echo "=== Active Network & GNSS LPP ==="
  "$adb_bin" shell 'echo "SELinux: $(getenforce)"; echo "Network: $(getprop gsm.network.type)"; echo "persist.sys.gps.lpp: $(getprop persist.sys.gps.lpp)"'
  echo "=== Persistent CarrierConfig Overrides ==="
  "$adb_bin" shell 'dumpsys carrier_config | awk "/mPersistentOverrideConfigs/{f=1} f{print} /mOverrideConfigs/{exit}"'
  echo "=== Recent ImsManager VoNR State ==="
  "$adb_bin" shell 'logcat -b radio -d | grep -iE "voNrAvailable|changeMmTelCapability" | tail -n 6' || true
}

cmd="${1:-}"
shift || true

case "$cmd" in
  build)
    do_build
    ;;
  status)
    do_status
    ;;
  apply|clear)
    adb_bin=$(find_adb)
    sub_id=""
    extra=()
    while [ $# -gt 0 ]; do
      case "$1" in
        --sub-id)
          sub_id="$2"; shift 2 ;;
        *)
          extra+=("$1"); shift ;;
      esac
    done
    [ -n "$sub_id" ] || sub_id=$(detect_sub_id "$adb_bin")
    echo "[*] Running CarrierConfigOverride $cmd for subId=$sub_id ..."
    run_on_device "$adb_bin" "$cmd" "$sub_id" "${extra[@]}"
    ;;
  *)
    echo "Usage: $0 <build|apply|status|clear> [options]" >&2
    exit 2
    ;;
esac
