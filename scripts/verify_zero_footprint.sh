#!/usr/bin/env bash
set -euo pipefail

if ! command -v strace >/dev/null 2>&1; then
    echo "ERROR: strace is required for zero-footprint verification and was not found." >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "ERROR: python3 is required to analyze strace syscall logs." >&2
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/bastion_audit.XXXXXX")"

cleanup() {
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

PORTABLE_A="$WORK_DIR/portable_a"
PORTABLE_B="$WORK_DIR/portable_b"
SENTINEL_HOME="$WORK_DIR/sentinel_home"
SENTINEL_XDG="$WORK_DIR/sentinel_xdg"
SENTINEL_TMP="$WORK_DIR/sentinel_tmp"
TRACE_PREFIX="$WORK_DIR/strace_log"

mkdir -p "$PORTABLE_A" "$SENTINEL_HOME" "$SENTINEL_XDG/cache" "$SENTINEL_XDG/config" "$SENTINEL_TMP"

cargo build --manifest-path "$REPO_ROOT/Cargo.toml" --quiet
BIN_SRC="$REPO_ROOT/target/debug/bastion-phase1"
BIN_A="$PORTABLE_A/bastion"
cp "$BIN_SRC" "$BIN_A"
chmod +x "$BIN_A"

export HOME="$SENTINEL_HOME"
export XDG_CONFIG_HOME="$SENTINEL_XDG/config"
export XDG_CACHE_HOME="$SENTINEL_XDG/cache"
export XDG_DATA_HOME="$SENTINEL_XDG/data"
export XDG_STATE_HOME="$SENTINEL_XDG/state"
export TMPDIR="$SENTINEL_TMP"

# 1. File/dir creation, cache writes, file modifications, temp files, and child/grandchild writes
strace -ff -e trace=openat,openat2,mkdir,mkdirat,unlink,unlinkat,rename,renameat,renameat2,creat,truncate,truncate64 \
    -o "$TRACE_PREFIX" \
    "$BIN_A" run-child /bin/sh -c '
        set -eu
        echo "v1" > "$BASTION_PORTABLE_ROOT/config/settings.conf"
        echo "v2" > "$BASTION_PORTABLE_ROOT/config/settings.conf"
        echo "cached" > "$BASTION_PORTABLE_ROOT/cache/item.bin"
        TMP_FILE="$TMPDIR/child_temp.txt"
        echo "temp" > "$TMP_FILE"
        /bin/sh -c "echo grandchild > \"$BASTION_PORTABLE_ROOT/profiles/sub_state.txt\""
    '

# 2. Relocation test: move portable root and verify paths follow new root
mv "$PORTABLE_A" "$PORTABLE_B"
BIN_B="$PORTABLE_B/bastion"
RESOLVED_OUT="$("$BIN_B" resolve)"
CANON_B="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$PORTABLE_B")"

printf '%s\n' "$RESOLVED_OUT" | grep -q "^ROOT=${CANON_B}$"
test -f "$PORTABLE_B/config/settings.conf"
test -f "$PORTABLE_B/cache/item.bin"
test -f "$PORTABLE_B/temp/child_temp.txt"
test -f "$PORTABLE_B/profiles/sub_state.txt"

# 3. Analyze strace logs semantically across all traced PIDs
python3 - "$TRACE_PREFIX" "$PORTABLE_A" "$SENTINEL_HOME" "$SENTINEL_XDG" "$SENTINEL_TMP" <<'PY'
import glob
import os
import re
import sys

prefix, portable_a, s_home, s_xdg, s_tmp = sys.argv[1:]
sentinel_roots = [
    os.path.realpath(p) for p in (s_home, s_xdg, s_tmp)
]
portable_a_real = os.path.realpath(portable_a)

trace_files = glob.glob(prefix + ".*")
if not trace_files:
    print("ERROR: no strace output files produced.", file=sys.stderr)
    sys.exit(1)

write_syscalls = {
    "mkdir", "mkdirat",
    "unlink", "unlinkat",
    "rename", "renameat", "renameat2",
    "creat", "truncate", "truncate64",
    "openat", "openat2",
}

def is_write_call(name: str, args_str: str) -> bool:
    if name in {"mkdir", "mkdirat", "unlink", "unlinkat", "rename", "renameat", "renameat2", "creat", "truncate", "truncate64"}:
        return True
    if name in {"openat", "openat2"}:
        return bool(re.search(r"\b(O_WRONLY|O_RDWR|O_CREAT|O_TRUNC)\b", args_str))
    return False

def extract_paths(args_str: str):
    return re.findall(r'"([^"]+)"', args_str)

line_re = re.compile(r'^(?P<call>[a-zA-Z0-9_]+)\((?P<args>.*)\)\s*=\s*(?P<ret>[^\s]+)')
violations = []
observed_write_calls = 0

for tf in sorted(trace_files):
    with open(tf, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or "<unfinished ...>" in line or "<... " in line:
                continue
            m = line_re.match(line)
            if not m:
                continue
            call = m.group("call")
            args_str = m.group("args")
            ret = m.group("ret")

            if call not in write_syscalls:
                continue
            # Ignore failed syscalls (negative return value)
            if ret.startswith("-") and ret != "-1":
                continue
            if ret == "-1":
                continue

            if not is_write_call(call, args_str):
                continue

            observed_write_calls += 1
            for p in extract_paths(args_str):
                real_p = os.path.realpath(p)
                for s_root in sentinel_roots:
                    if real_p == s_root or real_p.startswith(s_root + os.sep):
                        violations.append(f"{os.path.basename(tf)}: {call} touched sentinel '{real_p}' ({line})")

if observed_write_calls == 0:
    print("ERROR: zero successful write-capable syscalls observed in strace logs.", file=sys.stderr)
    sys.exit(1)

if violations:
    for v in violations:
        print("VIOLATION:", v, file=sys.stderr)
    sys.exit(1)

print(f"OK: analyzed {len(trace_files)} strace process logs, observed {observed_write_calls} successful write-capable syscalls, zero sentinel writes.")
PY

# 4. Assert sentinel directories contain no entries
for d in "$SENTINEL_HOME" "$SENTINEL_XDG/cache" "$SENTINEL_XDG/config" "$SENTINEL_TMP"; do
    if [ -n "$(ls -A "$d" 2>/dev/null || true)" ]; then
        echo "ERROR: sentinel directory '$d' is not empty." >&2
        ls -la "$d" >&2
        exit 1
    fi
done