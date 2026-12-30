# 第三方来源

## Microsoft SEAL

- 来源：https://github.com/microsoft/SEAL/tree/61cc4c779e4fac2ef13f8d3daab716298d345e2e
- 版本：v4.7.3
- 许可证：MIT，全文见 [LICENSES/SEAL-MIT.txt](LICENSES/SEAL-MIT.txt)
- 参考范围：序列化格式、参数标识的计算方法、默认模数和安全上限表、素数搜索顺序、NTT 单位根的选取和输出顺序、批处理槽位顺序、旋转的方向和拆分方式、加密流程、重线性化密钥的结构和默认误差分布、噪声预算的定义。用 MoonBit 重新实现，没有逐行翻译。
- 出现位置：仓库和 mooncakes 包中的 MoonBit 实现；`docs/design.md`；`ntt`、`params`、`bfv`、`encoder` 测试中由 SEAL 生成的数值。`interop/fixtures/*.bin` 由 SEAL 4.7.3 生成，只在仓库里，不进 mooncakes 包。没有收录 SEAL 的源文件。`interop/` 只在编译时链接 SEAL。

## moonbitlang/x

- 来源：https://github.com/moonbitlang/x ，版本 0.5.10
- 许可证：Apache-2.0
- 用途：`interop/` 里的工具和测试用它读写文件。作为依赖引用，没有复制源码。加密库本身的 package 不使用它。
