#!/usr/bin/env bash
set -euo pipefail

BIN_PATH="${1:-target/debug/bastion}"

if [ ! -f "$BIN_PATH" ]; then
  echo "error: binary not found at '$BIN_PATH'" >&2
  exit 1
fi

TMP_BASE="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_BASE"
}
trap cleanup EXIT

PORTABLE_DIR="$TMP_BASE/portable"
FAKE_HOME="$TMP_BASE/home"
FAKE_XDG_CONFIG="$TMP_BASE/xdg_config"
FAKE_XDG_CACHE="$TMP_BASE/xdg_cache"
FAKE_XDG_DATA="$TMP_BASE/xdg_data"
FAKE_XDG_STATE="$TMP_BASE/xdg_state"

mkdir -p "$PORTABLE_DIR" "$FAKE_HOME" "$FAKE_XDG_CONFIG" "$FAKE_XDG_CACHE" "$FAKE_XDG_DATA" "$FAKE_XDG_STATE"
cp "$BIN_PATH" "$PORTABLE_DIR/bastion"
chmod +x "$PORTABLE_DIR/bastion"

# Startup status check must not create runtime/ or eager empty directories.
"$PORTABLE_DIR/bastion" >/dev/null

if [ -e "$PORTABLE_DIR/runtime" ]; then
  echo "error: forbidden runtime/ directory created on startup" >&2
  exit 1
fi

if [ -e "$PORTABLE_DIR/profiles" ] || [ -e "$PORTABLE_DIR/cache" ] || [ -e "$PORTABLE_DIR/config" ]; then
  echo "error: unexpected eager directory created on startup" >&2
  exit 1
fi

# Verify isolated child environment does not write into host home/XDG paths.
env -i \
  PATH="$PATH" \
  HOME="$FAKE_HOME" \
  XDG_CONFIG_HOME="$FAKE_XDG_CONFIG" \
  XDG_CACHE_HOME="$FAKE_XDG_CACHE" \
  XDG_DATA_HOME="$FAKE_XDG_DATA" \
  XDG_STATE_HOME="$FAKE_XDG_STATE" \
  "$PORTABLE_DIR/bastion" run-child /bin/sh -c 'test "$BASTION_PORTABLE_ROOT" = "'"$PORTABLE_DIR"'"'

if [ -n "$(ls -A "$FAKE_HOME" "$FAKE_XDG_CONFIG" "$FAKE_XDG_CACHE" "$FAKE_XDG_DATA" "$FAKE_XDG_STATE" 2>/dev/null || true)" ]; then
  echo "error: host home or XDG directories were modified" >&2
  exit 1
fi

echo "verify_zero_footprint: ok ($PORTABLE_DIR/bastion)"