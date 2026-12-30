# 测试发现的错误

每条记录：现象、哪个测试发现的、原因、修复的提交。

## 1. 读取参数文件时接受了无效的素数

- 现象：把参数文件里素数的一个字节改掉，`load_params` 仍然成功，要到 `Context::new` 才报错。
- 发现：`sealio/reject_test.mbt` 的 “every byte of the metadata is checked”，偏移 49。
- 原因：`Params` 只检查了素数的总长度和重复，没有检查是否为素数、是否满足 q ≡ 1 (mod 2N)。这些检查只在建立 NTT 表时才做。
- 修复：`5568581`，把检查移到 `Params` 的构造函数里。
