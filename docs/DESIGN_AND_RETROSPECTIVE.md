# MoonPickle — Architecture, Engineering Tradeoffs & Verification Retrospective

## 1. Problem Statement & Ecosystem Gap

Across 4,077 registered modules in the `mooncakes.io` registry (audited on 2026-11-28), MoonBit's growing ML/AI ecosystem already included tooling for SafeTensors (`safetensors-toolkit`), GGUF (`gguf`), ONNX (`onnx`), and tokenizers (`tokenizers-moonbit`), yet had **zero** implementations for **Python Pickle** (`.pkl` / PyTorch `.pt` / `.pth`).

Because Python's `pickle` is a stack-based virtual machine rather than a passive data format, calling `pickle.loads()` on untrusted model weights permits arbitrary code execution (**CWE-502**). MoonPickle solves this by providing a **pure-MoonBit, zero-FFI, zero-execution** Pickle Protocol 0–5 toolchain that runs identically on Native, Wasm, Wasm-GC, and JavaScript.

---

## 2. Architecture & Package Boundaries

Following MoonBit 1.0 package-ownership best practices, each layer owns its public concrete types and maintains strict unidirectional dependencies:

```text
moonpickle (root facade: pub using + ergonomic decode/disassemble/execute/encode/scan)
 ├── types/      # 68 CPython 3.14 Opcodes, OpArg, Instruction, symbolic Value AST, DecodeLimits, PickleError
 ├── codec/      # Protocol 0-5 binary/ASCII decoder, multi-stream decoder, pickletools.dis disassembler
 ├── vm/         # Heap-arena symbolic VM, cycle detector, POPped side-effect tracer, PyTorch tensor extractor
 ├── encoder/    # Safe Protocol 4/5 framed binary encoder (refuses executable nodes by default)
 ├── archive/    # Pure-MoonBit ZIP central-directory reader for PyTorch .pt/.pth archives + polyglot checks
 ├── scanner/    # 10-rule CWE-502 security engine (MPK001-MPK010), 4 policies, Text / JSON / SARIF 2.1.0
 ├── cmd/moonpickle/  # CLI executable (wasm + native via moonbitlang/core/async/fs)
 ├── wasm_api/        # Foreign library (#export_name) for JS ESM & Wasm-GC browser sandboxes
 └── benchmarks/      # @bench performance suite
```

### Key Engineering Decisions & Tradeoffs

1. **Heap-Allocated Mutable Object Arena in `vm/` (vs. Value-Copying Stack)**
   - *Challenge*: Python Pickle pushes an `EMPTY_LIST` / `EMPTY_DICT`, stores it in the memo table via `MEMOIZE`/`BINPUT`, and **later** populates it via `APPENDS`/`SETITEMS` — or appends the container to itself (`a = []; a.append(a)`).
   - *Design*: `vm/` separates mutable heap objects (`HList`, `HDict`, `HSet`, `HMutObj`) inside an indexed `arena : Array[HeapObj]` from immutable stack handles (`HeapRef(Int32)`). During materialization (`VmVal -> Value`), an active-ancestor `visiting` set detects true reference cycles cleanly and emits `PMemoRef(id)` instead of overflowing the call stack, while still expanding acyclic shared DAG nodes faithfully.
2. **Execution-Time Discarded-Call Tracking (`MPK004`)**
   - *Challenge*: Real-world pickle exploits routinely run `os.system(...)` via `REDUCE`, immediately discard the return value with `POP` or `POP_MARK`, and return an innocent `{}` dictionary. Scanners that only walk the final returned AST miss this completely.
   - *Design*: Every callable/object-construction instruction records a `TraceEvent` linked to its heap object cell; `POP` and `POP_MARK` mark discarded call events as `discarded = true`, triggering a critical `MPK004` finding with exact byte offset and symbolic expression.
3. **Exact Signed Two's-Complement `BigInt` Codec (`LONG1` / `LONG4`)**
   - *Design*: Uses `@bigint.BigInt` with minimal signed little-endian two's-complement conversion (`byte_len = ((-n - 1).bit_length() / 8) + 1` for negative integers), supporting arbitrarily large Python integers (verified up to `±2^2200` against CPython 3.14).
4. **Zero-Dependency PyTorch `.pt` Inspection Scope**
   - *Boundary*: PyTorch's `torch.save()` writes `*/data.pkl` into a ZIP archive using `ZIP_STORED` (method 0, uncompressed) by default. `archive/zip.mbt` parses ZIP EOCD, Central Directory, and Local File Headers directly in pure MoonBit without external dependencies, detecting duplicate `data.pkl` shadowing, path traversal, and leading/trailing polyglot bytes. Compressed (`DEFLATE`, method 8) entries are explicitly flagged as `MPK010` warnings rather than silently skipped.

---

## 3. Verification Closed Loop & Real Bugs Caught by the Harness

Rather than relying on unverified code, every milestone was validated through four independent automated gates:

1. **Strict Compiler Gate (`moonx scripts/verify.mbtx`)**: `moon check --target all --deny-warn`, `moon test`, `moon build --target js wasm_api`, `moon build --target wasm-gc wasm_api`.
2. **Live CPython 3.14.4 Differential Oracle (`scripts/diff_cpython.py`)**: 604 automated assertions across 5 suites (value parity across Protocols 0–5, opcode-for-opcode `pickletools.genops()` parity, MoonBit-encoded Protocol 4 decoded back by CPython `pickle.loads()`, 18-case red-team exploit/archive corpus, and 150-case random byte-mutation fuzzing).
3. **Executable Documentation (`README.mbt.md` + `facade.mbt` docstrings)**: Checked and executed by `moon test`.
4. **Release Benchmarks (`moon bench benchmarks --release`)** & **Coverage (`moon coverage analyze`)**.

### Concrete Defects Caught & Prevented by Our Harness

| Defect Caught | How It Was Detected | Fix Applied |
| :--- | :--- | :--- |
| **Multi-target incompatibility on `--target js` / `wasm-gc` for CLI** | `moonx scripts/verify.mbtx` running `moon check --target all --deny-warn` caught that `moonbitlang/core/async/fs` only defines `read_binary` on `wasm` and `native`. | Scoped `cmd/moonpickle/moon.pkg` to `supported_targets = "wasm+native"` and `wasm_api/moon.pkg` to `supported_targets = "js+wasm+wasm-gc"`, keeping all 6 core library packages 100% portable across all 4 targets. |
| **Off-by-one `FRAME` length and UTF-8 string length in hand-crafted fixtures** | Strict `FRAME` remaining-bytes validation and `@utf8.decode` validation immediately rejected truncated/over-long byte counts instead of silently over-reading. | Fixed fixture lengths and retained strict bounds checks (`UnexpectedEof` / `InvalidUtf8`) verified by 150 mutation fuzz cases. |
| **MoonBit 1.0 strict API/keyword conventions (`readonly`, `method`, `pub using`, `extend`)** | `moon check --deny-warn` caught reserved identifiers, deprecated `inspect(Option)` usage, and unqualified enum access through `pub using` facades. | Adopted canonical MoonBit 1.0 idioms (`is_readonly`, `comp_method`, `debug_inspect`, `Show::to_string`, `@json.ToJson::to_json`, qualified `@mp.Value::*`). |

---

## 4. Benchmarks (Wasm Release Target)

Measured with `moon bench benchmarks --release` on a 200-entry structured Protocol 4 checkpoint payload:

| Operation | Mean ± σ | Range (min … max) |
| :--- | ---: | ---: |
| Bytecode Decode (`decode`) | **277.89 µs ± 4.12 µs** | 270.29 µs … 283.46 µs |
| Symbolic VM Execution (`execute`) | **697.34 µs ± 8.33 µs** | 687.83 µs … 717.20 µs |
| Full CWE-502 Security Scan (`scan`) | **894.73 µs ± 31.72 µs** | 857.63 µs … 944.45 µs |
| Protocol 4 Binary Encode (`encode`) | **86.09 µs ± 843.56 ns** | 85.07 µs … 87.44 µs |

---

## 5. AI-Assisted Development Disclosure & Responsibility

AI tooling (Antigravity / Gemini) assisted with ecosystem auditing, opcode table scaffolding, test-case generation, and documentation drafting. Every architectural boundary (heap-arena cycle handling, discarded-call taint tracking, ZIP shadowing checks, multi-target layout) was explicitly designed and independently verified against **CPython 3.14.4** (`pickle`, `pickletools`), **Node.js ESM runtime**, **`moon check --target all --deny-warn`**, and **150 random byte-mutation fuzz runs** with zero panics and 604/604 passing differential assertions.

## 6. Known Boundaries & Next Roadmap

- **Current Scope Boundaries**:
  - PyTorch `.pt` ZIP inspection currently decodes `ZIP_STORED` (method 0, PyTorch's default) natively and warns (`MPK010`) on `DEFLATE`-compressed `.pkl` archive entries.
  - Protocol 5 out-of-band buffers (`NEXT_BUFFER` / `READONLY_BUFFER`) are represented symbolically as `POutOfBandBuffer(index, is_readonly)` since raw buffer streams are external to the Pickle byte stream.
- **Planned Enhancements (Q2 Continuation)**:
  - Pure-MoonBit DEFLATE decompression support for compressed `.pt` / `.npz` archive entries.
  - NumPy `.npy` binary header & shape/dtype inspector.
  - Publish to `mooncakes.io` and add GitHub Actions CI running `moonx scripts/verify.mbtx` and `scripts/diff_cpython.py` on every PR.
