#!/usr/bin/env bash
# Exchange files between SEAL and this library in both directions, for every
# backend and both degrees. Usage: interop/run.sh PATH_TO_SEAL_TOOL
set -euo pipefail
cd "$(dirname "$0")/.."
seal_tool=$1
work=_build/exchange
rm -rf "$work"
mkdir -p "$work"

exchange() {
  local target=$1
  moon_tool() {
    moon run interop/cli --release --target "$target" --target-dir "_build/interop-$target" -- "$@"
  }
  for degree in 4096 8192; do
    echo "== $target, n = $degree"
    local from_seal=$work/$target-$degree-seal
    local from_moon=$work/$target-$degree-moon
    mkdir -p "$from_seal" "$from_moon"

    # SEAL's keys and ciphertexts; computation here; SEAL decrypts.
    "$seal_tool" make "$from_seal" "$degree"
    moon_tool compute "$from_seal"
    "$seal_tool" verify "$from_seal"

    # The other way round.
    moon_tool make "$from_moon" "$degree"
    "$seal_tool" compute "$from_moon"
    moon_tool verify "$from_moon"
  done
}

# The backends do not depend on each other, so run them side by side. Each runs
# in its own shell, because `set -e` has no effect inside an `||` or `if`.
declare -A jobs
for target in native js wasm-gc; do
  (exchange "$target") >"$work/$target.log" 2>&1 &
  jobs[$target]=$!
done
failed=0
for target in native js wasm-gc; do
  wait "${jobs[$target]}" || failed=1
  cat "$work/$target.log"
done
if [ "$failed" -ne 0 ]; then
  echo "the exchange with SEAL failed" >&2
  exit 1
fi

# With the same seed, every backend must have written the same files.
for degree in 4096 8192; do
  for file in secret_key public_key relin_keys galois_keys a b product; do
    for target in js wasm-gc; do
      cmp "$work/native-$degree-moon/$file.bin" "$work/$target-$degree-moon/$file.bin"
    done
  done
done
echo "all backends wrote identical files"
