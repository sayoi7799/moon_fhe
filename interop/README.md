# 和 SEAL 对照

`seal_tool` 链接 Microsoft SEAL 4.7.3（提交 `61cc4c779e4fac2ef13f8d3daab716298d345e2e`），用来生成测试里的预期值。预期值不手写。

需要 CMake 和 C++17 编译器。Windows 上可以用 Visual Studio 自带的 CMake。在仓库根目录运行：

```bash
git clone --depth 1 --branch v4.7.3 https://github.com/microsoft/SEAL _build/seal
git -C _build/seal rev-parse HEAD   # 核对提交号
cmake -S _build/seal -B _build/seal-build -DCMAKE_BUILD_TYPE=Release -DSEAL_USE_MSGSL=OFF -DSEAL_USE_ZLIB=OFF -DSEAL_USE_ZSTD=OFF -DSEAL_BUILD_DEPS=OFF
cmake --build _build/seal-build --config Release --target seal --parallel
cmake -S interop -B _build/interop -DCMAKE_BUILD_TYPE=Release -DSEAL_DIR="$PWD/_build/seal-build/cmake"
cmake --build _build/interop --config Release
```

| 命令 | 输出 | 用在 |
|---|---|---|
| `seal_tool ntt-vectors` | 每个默认素数的单位根、部分 NTT 输出和全部输出的校验和 | `ntt/ring_test.mbt` |
| `seal_tool fresh-noise` | 默认参数下 200 次全新加密的噪声预算范围 | `bfv/encrypt_test.mbt` |
| `seal_tool batch-vectors` | 批处理编码的部分系数和校验和 | `encoder/encoder_test.mbt` |
| `seal_tool evaluate-noise` | 16 次加法、1 次明文乘法后的噪声预算范围 | `encoder/homomorphic_test.mbt` |
| `seal_tool multiply-noise` | 连续平方并重线性化 6 次，每次之后的噪声预算范围 | `encoder/homomorphic_test.mbt` |
