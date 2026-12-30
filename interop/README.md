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

## 双向互通

```bash
bash interop/run.sh _build/interop/seal_tool
```

Windows 上用 Git Bash 运行，路径是 `_build/interop/Release/seal_tool.exe`。

`seal_tool` 和 `interop/cli` 有相同的三个命令，读写同名文件：

| 命令 | 作用 |
|---|---|
| `make DIR 4096\|8192` | 生成密钥、两个密文、一个明文、一个三项的乘积，以及 1、−1、4、−2 四种旋转和列交换的密钥 |
| `compute DIR` | 读取以上文件，解密核对，再写出各种运算的结果 |
| `verify DIR` | 解密并核对对方的结果；由输入唯一确定的 12 种运算还要逐字节比较 |

脚本同时跑三个后端，对每个后端和每种尺寸各跑两遍：一遍由 SEAL 生成密钥、本库计算、SEAL 核对，另一遍反过来。最后确认三个后端用同一个测试种子写出的文件完全相同。

## 固定样本

`interop/fixtures/*.bin` 由 `seal_tool make` 生成（N=4096），让没有 SEAL 的环境也能跑互通测试。其中的私钥是公开的，不能用来保护任何数据。

`fixture_test.mbt` 里的摘要是 `seal_tool compute` 写出的文件的 BLAKE2b-256，可以用 `b2sum -l 256` 重算。SEAL 每次生成的密钥都不同，所以更新样本时要连同摘要一起更新。
