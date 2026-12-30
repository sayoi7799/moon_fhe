# Changelog

## Unreleased

- `modarith`：最长 61 位的模加、减、乘、幂、逆，素数判断和搜索，最小本原单位根。
- `ntt`：Z_q[x]/(x^n+1) 上的 NTT 和多项式运算，素数最长 50 位。native 用 64 位整数，js 和 wasm-gc 用双精度浮点，结果相同。
- `interop/seal_tool`：用 SEAL 4.7.3 生成 NTT 对照数据。
