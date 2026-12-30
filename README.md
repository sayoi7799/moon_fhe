# moon_fhe

纯 MoonBit 实现的 BFV 同态加密库，目标是和 Microsoft SEAL 4.7.3 互相读取密文。支持 js、wasm-gc、native。

> **安全警告：本项目未经安全审计，不要用于生产。**
> BFV 不能防止主动篡改密文的攻击。不要把解密结果直接返回给不可信的一方。

开发中。目前可以加密、解密，对密文做加减乘、重线性化和旋转，并和 SEAL 互相读写文件。已完成的部分见 [CHANGELOG.md](CHANGELOG.md)，设计说明见 [docs/design.md](docs/design.md)。

## 示例：加密工资统计

三个部门各把几百到一千笔工资装进一个密文。服务端只拿到密文和公开密钥，算出全部工资的总额，再由客户端解密。

```bash
moon run examples/payroll --target native
```

`js` 也可以运行。wasm-gc 没有内置的安全随机源，需要调用方用 `RandomSource::from_function` 传入。

结果按明文模数 t 取余，所以 t 必须大于可能出现的最大总额。

## 和 SEAL 互通

`sealio` 读写 SEAL 4.x 的未压缩文件（`compr_mode_type::none`）：参数、明文、密文、私钥、公钥、重线性化密钥、旋转密钥。

用 SEAL 4.7.3 双向测试，覆盖三个后端和 N=4096、8192：

- SEAL 生成密钥和密文，本库读取、计算，SEAL 解密，15 种结果全部正确；反方向也一样。
- 其中 12 种运算的结果由输入唯一确定，两边写出的文件逐字节相同：密文加、减、取负，明文加、减、乘，不同大小的密文相加，重线性化，行旋转，列交换。
- 另外 3 种只比较解密结果：加密是随机的；密文乘法两边算法不同（SEAL 用近似算法，本库是精确的），后面接重线性化也一样。

不支持：压缩文件、用种子代替第二个多项式的文件（SEAL 的 `Serializable`）、模数切换之后的密文。遇到时会报出具体原因。

重跑方法见 [interop/README.md](interop/README.md)。

## 能乘几次

每次乘法都会消耗噪声预算。默认的 20 位明文模数下，N=4096 可以连乘 1 次，N=8192 可以连乘 4 次，和 SEAL 相同。预算用完后解密会报错，不会返回错误结果。

## 速度

N=8192，单位毫秒，7 次取最快。加密的数字包含测试用随机源的时间。

| 运算 | native | wasm-gc | js |
|---|---|---|---|
| 加密 | 19 | 10 | 21 |
| 解密 | 9 | 6 | 9 |
| 密文相加 | 0.1 | 0.4 | 0.8 |
| 乘明文 | 7 | 6 | 8 |
| 密文相乘（精确版） | 129 | 90 | 100 |
| 重线性化 | 15 | 15 | 20 |
| 旋转一次 | 15 | 15 | 21 |

用 `moon run benchmark --target native --release` 在自己的电脑上重测。以上数字来自一台 Windows 11 电脑，只适合比较各运算的相对快慢。

## 开发

```bash
moon check --target all --deny-warn
moon test --target all
```

## 许可证

Apache-2.0。第三方来源见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
