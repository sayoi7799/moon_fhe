# moon_fhe

纯 MoonBit 实现的 BFV 同态加密库，目标是和 Microsoft SEAL 4.7.3 互相读取密文。支持 js、wasm-gc、native。

> **安全警告：本项目未经安全审计，不要用于生产。**
> BFV 不能防止主动篡改密文的攻击。不要把解密结果直接返回给不可信的一方。

开发中。目前可以加密、解密，对密文做加减乘，以及重线性化。旋转和读写 SEAL 文件还没有完成。已完成的部分见 [CHANGELOG.md](CHANGELOG.md)，设计说明见 [docs/design.md](docs/design.md)。

## 示例：加密工资统计

每个员工加密三个月的工资，服务端只拿到密文就算出每月总额，再由客户端解密。

```bash
moon run examples/payroll --target native
```

`js` 也可以运行。wasm-gc 没有内置的安全随机源，需要调用方用 `RandomSource::from_function` 传入。

结果按明文模数 t 取余，所以 t 必须大于可能出现的最大总额。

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
| 重线性化 | 15 | 16 | 21 |

用 `moon run benchmark --target native --release` 在自己的电脑上重测。以上数字来自一台 Windows 11 电脑，只适合比较各运算的相对快慢。

## 开发

```bash
moon check --target all --deny-warn
moon test --target all
```

## 许可证

Apache-2.0。第三方来源见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
