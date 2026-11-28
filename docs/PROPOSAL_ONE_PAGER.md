# MoonPickle 项目申报一页说明（2026 MoonBit 黑客松）

## 项目名称
**MoonPickle** — 纯 MoonBit 实现的零执行 Python Pickle（Protocol 0–5）字节码反汇编器、符号执行虚拟机、安全编解码器与 ML 供应链安全扫描引擎

## 解决的真实问题与生态空白
在 `mooncakes.io` 全部 4,077 个已发布模块中，MoonBit 的 AI/ML 生态已经具备 SafeTensors、GGUF、ONNX 与分词器工具，但**尚无任何 Python Pickle 编解码器或安全审计工具**。而 Python Pickle 仍是 PyTorch（`.pt`/`.pth`）与 scikit-learn 模型权重的主流格式，也是 AI 供应链最严重的反序列化远程代码执行漏洞（**CWE-502**）来源。

**MoonPickle** 不依赖任何 Python 运行时或 C FFI，纯 MoonBit 1.0 实现，支持 **Native / Wasm / Wasm-GC / JS ESM** 四后端，可在 CLI、CI/CD 或纯浏览器端零上传、零执行地解析、反汇编、编码和审计任意 `.pkl` / `.pt` 文件。

## 核心功能与技术亮点
1. **完整 Protocol 0–5 字节码解码与反汇编（`codec`）**：覆盖 CPython 3.14 全部 **68 条操作码**（含 `FRAME` 边界校验、`LONG1`/`LONG4` 任意精度补码、`BINFLOAT` 大端 IEEE-754、Protocol 0 `raw-unicode-escape` / 转义字符串、多流拼接解析），输出兼容 `pickletools.dis()`。
2. **零执行符号虚拟机与循环引用安全（`vm`）**：采用可变堆 Arena 建模 `MEMOIZE`/`BINPUT` 原地容器修改与自引用环（`a = []; a.append(a)`），防栈溢出；记录全量调用轨迹并追踪被 `POP`/`POP_MARK` 丢弃的隐蔽副作用调用；内置 PyTorch `_rebuild_tensor_v2` 张量元数据提取器。
3. **安全 Protocol 4/5 二进制编码器（`encoder`）**：将纯数据 `Value` 编码为带 `FRAME` 帧的 CPython 兼容二进制流，默认拒绝序列化可执行符号节点。
4. **纯 MoonBit PyTorch `.pt` ZIP 容器解析（`archive`）**：解析 EOCD 与中央目录，读取 PyTorch 默认 STORED `data.pkl`，检测同名 `data.pkl` 覆盖攻击、路径穿越与 ZIP 多态（polyglot）载荷。
5. **CWE-502 安全扫描引擎与 SARIF 2.1.0 输出（`scanner`）**：内置 10 条规则（`MPK001`–`MPK010`）与 4 种策略（`StrictData` / `PyTorchSafe` / `NumPySafe` / `Custom`），识别直接 RCE、反射链绕过（`getattr`/`attrgetter`/`partial`）、`POP` 隐藏载荷、动态 `STACK_GLOBAL`、`BUILD` 劫持与多流拼接，支持 Text / JSON / **SARIF 2.1.0**（可直接接入 GitHub Code Scanning）。

## 自动化验证闭环（已全部实测通过）
- **多后端零警告门禁（`moonx scripts/verify.mbtx`）**：`moon check --target all --deny-warn`、`moon test`（含 docstring 与 `README.mbt.md` 可执行文档测试）、JS ESM & Wasm-GC 导出构建全部通过。
- **CPython 3.14.4 实时差分测试与模糊测试（`scripts/diff_cpython.py`）**：
  - Protocol 0–5 值解码一致性：**192 / 192** 通过；
  - `pickletools.genops()` 逐操作码一致性：**210 / 210** 通过；
  - MoonBit 编码 -> CPython `pickle.loads()` 双向回环：**34 / 34** 通过；
  - 红队 CWE-502 攻击与 PyTorch `.pt` 样本集：**18 / 18**（100% 检出、0 误报）；
  - 随机字节变异模糊测试：**150 / 150** 零崩溃。
- **Wasm Release 基准测试（`moon bench`）**：200 条记录 Protocol 4 模型解码仅 **278 µs**，全量安全扫描仅 **895 µs**，编码仅 **86 µs**。
