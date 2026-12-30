#!/usr/bin/env bash
# Exchange files between SEAL and this library in both directions, for every
# backend and both degrees. Usage: interop/run.sh PATH_TO_SEAL_TOOL
set -euo pipefail
cd "$(dirname "$0")/.."
seal_tool=$1
work=_build/exchange
rm -rf "$work"

for target in native js wasm-gc; do
  moon build interop/cli --release --target "$target"
  moon_tool() {
    moon run interop/cli --release --target "$target" -- "$@"
  }
  for degree in 4096 8192; do
    echo "== $target, n = $degree"
    from_seal=$work/$target-$degree-seal
    from_moon=$work/$target-$degree-moon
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
done

# With the same seed, every backend must have written the same files.
for degree in 4096 8192; do
  for file in secret_key public_key relin_keys a b product; do
    for target in js wasm-gc; do
      cmp "$work/native-$degree-moon/$file.bin" "$work/$target-$degree-moon/$file.bin"
    done
  done
done
echo "all backends wrote identical files"
