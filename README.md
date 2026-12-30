# moon_fhe

纯 MoonBit 实现的 BFV 同态加密库，目标是和 Microsoft SEAL 4.7.3 互相读取密文。支持 js、wasm-gc、native。

> **安全警告：本项目未经安全审计，不要用于生产。**
> BFV 不能防止主动篡改密文的攻击。不要把解密结果直接返回给不可信的一方。

开发中。目前可以生成密钥、加密和解密，还不能对密文做计算。已完成的部分见 [CHANGELOG.md](CHANGELOG.md)，设计说明见 [docs/design.md](docs/design.md)。

## 开发

```bash
moon check --target all --deny-warn
moon test --target all
```

## 许可证

Apache-2.0。第三方来源见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
