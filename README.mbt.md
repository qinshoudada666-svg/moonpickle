# MoonPickle

> **Zero-execution Python Pickle (Protocol 0–5) bytecode disassembler, symbolic VM, Protocol 4/5 safe encoder, PyTorch `.pt` archive inspector, and CWE-502 ML supply-chain security scanner — written in 100% pure MoonBit 1.0 with zero external dependencies.**

MoonPickle compiles across **Native, Wasm, Wasm-GC, and JavaScript ESM** from a single pure-MoonBit codebase, enabling safe offline inspection of untrusted `.pkl`, `.pt`, `.pth`, and `.ckpt` machine-learning artifacts anywhere — from CI/CD pipelines to browser sandboxes — without ever invoking Python's `pickle.loads()`.

---

## Why MoonPickle? (Ecosystem Gap)

While MoonBit's AI/ML ecosystem already has libraries for SafeTensors, GGUF, ONNX, and tokenizers, **Python Pickle** remains the dominant serialization format for PyTorch checkpoints and scikit-learn models — and the #1 ML model supply-chain attack vector (**CWE-502: Deserialization of Untrusted Data**). Prior to MoonPickle, `mooncakes.io` had **zero** Python Pickle codecs or security scanners across 4,077 registered modules.

### Key Capabilities

| Capability | Description |
| :--- | :--- |
| **Full Protocol 0–5 Codec (`codec`)** | Decodes all **68 CPython 3.14 opcodes** (`PROTO`, `FRAME`, `LONG1`/`LONG4`, `BINFLOAT`, `UNICODE` raw-unicode-escape, `STRING` escapes, `BYTEARRAY8`, `NEXT_BUFFER`, `STACK_GLOBAL`, `NEWOBJ_EX`, etc.) with bounded DoS limits (`DecodeLimits`). |
| **`pickletools.dis` Disassembler (`codec`)** | Emits exact byte-offset bytecode listings and opcode histograms, verified opcode-for-opcode against CPython 3.14 `pickletools.genops()`. |
| **Zero-Execution Symbolic VM (`vm`)** | Heap-arena abstract interpreter supporting mutable memo mutations, **cyclic self-references** (`a = []; a.append(a)`), arbitrary-precision `@bigint.BigInt`, **discarded `POP`/`POP_MARK` side-effect tracking**, and **PyTorch tensor descriptor extraction** (`_rebuild_tensor_v2`). |
| **Safe Protocol 4/5 Encoder (`encoder`)** | Encodes pure-data `Value` graphs into framed CPython-compatible binary streams while rejecting executable callable nodes by default. |
| **PyTorch `.pt` ZIP Inspector (`archive`)** | Pure-MoonBit ZIP central-directory parser that reads PyTorch's STORED `*/data.pkl` entries and detects duplicate-entry shadowing, path traversal, and ZIP polyglots. |
| **CWE-502 Security Scanner (`scanner`)** | 10-rule engine (`MPK001`–`MPK010`) with 4 policies (`StrictData`, `PyTorchSafe`, `NumPySafe`, `Custom`), catching direct RCE, reflection gadgets (`getattr`/`attrgetter`/`partial`), stealth `POP`ped payloads, dynamic `STACK_GLOBAL`, `BUILD` `__setstate__` hijacks, and multi-stream polyglots. Exports **Text, JSON, and SARIF 2.1.0**. |
| **CLI & Browser/Wasm Bridge** | Ready-to-run CLI (`cmd/moonpickle`) + JS/Wasm-GC foreign library (`wasm_api`) + zero-upload client-side browser scanner (`demo/index.html`). |

---

## Quick Start (Executable MoonBit Examples)

Every snippet below is type-checked and executed directly by `moon test`:

### 1. Decode & Disassemble Pickle Bytecode

```mbt check
///|
test "readme: decode and disassemble" {
  let raw : Bytes = b"\x80\x04\x95\x11\x00\x00\x00\x00\x00\x00\x00\x7d\x94\x28\x8c\x01k\x94K*\x8c\x02ok\x94\x88u."
  let stream = @moonpickle.decode(raw[:])
  inspect(stream.effective_protocol(), content="4")
  let listing = @moonpickle.disassemble(raw[:])
  assert_true(listing.contains("SHORT_BINUNICODE 'k'"))
  assert_true(listing.contains("BININT1 42"))
}
```

### 2. Zero-Execution Symbolic VM & Safe Protocol 4 Roundtrip

```mbt check
///|
test "readme: safe encode and symbolic execute" {
  let data = @moonpickle.Value::PDict([
    (@moonpickle.Value::PStr("epoch"), @moonpickle.Value::int(10)),
    (@moonpickle.Value::PStr("loss"), @moonpickle.Value::PFloat(0.125)),
    (@moonpickle.Value::PStr("ok"), @moonpickle.Value::PBool(true)),
  ])
  let encoded = @moonpickle.encode(data)
  let res = @moonpickle.execute(encoded[:])
  assert_eq(res.value, data)
  assert_true(res.value.is_pure_data())
}
```

### 3. Catch Stealth `POP`ped RCE & Export SARIF 2.1.0

```mbt check
///|
test "readme: catch stealth popped RCE and export SARIF" {
  // Executes os.system("id"), POPs the result, then returns an innocent {}!
  let stealth : Bytes = b"cos\nsystem\n\x8c\x02id\x85R0}."
  let report = @moonpickle.scan(
    stealth[:],
    policy=@moonpickle.Policy::PyTorchSafe,
  )
  inspect(report.verdict, content="MALICIOUS")
  assert_true(report.findings.iter().any(f => f.rule_id == "MPK001"))
  assert_true(report.findings.iter().any(f => f.rule_id == "MPK004"))
  let sarif = report.to_sarif_json(artifact_uri="checkpoint.pkl").stringify()
  assert_true(sarif.contains("\"version\":\"2.1.0\""))
}
```

---

## CLI Usage

```bash
# Built-in self-contained demonstration (safe payload + stealth RCE + disassembly)
moon run cmd/moonpickle -- demo

# Scan a .pkl or PyTorch .pt checkpoint (text / json / sarif)
moon run cmd/moonpickle -- scan --policy pytorch --format text model.pt
moon run cmd/moonpickle -- scan --policy strict --format sarif data.pkl

# Disassemble bytecode (pickletools.dis format)
moon run cmd/moonpickle -- dis data.pkl

# Inspect decoded symbolic value as JSON or Python repr
moon run cmd/moonpickle -- inspect --format json data.pkl
```

### Client-Side Browser Demo (Zero Upload)

```bash
moon build --target js wasm_api
python -m http.server 8080
# Open http://localhost:8080/demo/index.html
```

---

## Verification, Differential Harness & Benchmarks

MoonPickle is verified continuously using a multi-layer verification loop:

1. **MoonBit `.mbtx` Multi-Target Gate (`moonx scripts/verify.mbtx`)**:
   - `moon check --target all --deny-warn` (Zero warnings across `wasm`, `wasm-gc`, `js`, `native`)
   - `moon test -v` (Unit, black-box, docstring, and executable `README.mbt.md` tests)
   - `moon build --target js wasm_api` & `moon build --target wasm-gc wasm_api`
2. **Live CPython 3.14.4 Differential & Fuzzing Harness (`python scripts/diff_cpython.py`)**:
   - **Suite A (Cross-Protocol Value Parity, Protocols 0–5)**: **192 / 192 passed** (including `BigInt` > 2200 bits, `NaN`/`Inf`, CJK/emoji, tricky `raw-unicode-escape`, `BYTEARRAY8`, shared DAG refs, cyclic lists).
   - **Suite B (Opcode-by-Opcode Parity vs `pickletools.genops()`)**: **210 / 210 passed**.
   - **Suite C (Bidirectional Roundtrip: MoonBit Protocol 4 Encoder -> CPython `pickle.loads()`)**: **34 / 34 passed**.
   - **Suite D (Red-Team CWE-502 & PyTorch `.pt` ZIP Corpus)**: **18 / 18 passed** (100% True Positives, 0% False Positives).
   - **Suite E (Byte-Mutation Crash-Freedom Fuzzing)**: **150 / 150 passed** (0 panics/traps on truncated, bit-flipped, and random inputs).
3. **Wasm Release Benchmarks (`moon bench benchmarks --release`)** on a 200-entry structured Protocol 4 checkpoint:
   - Bytecode decode: **277.9 µs**
   - Symbolic VM execution: **697.3 µs**
   - Full CWE-502 security audit: **894.7 µs** (< 0.9 ms)
   - Protocol 4 binary encode: **86.1 µs**

See [`docs/DESIGN_AND_RETROSPECTIVE.md`](docs/DESIGN_AND_RETROSPECTIVE.md) for architecture details, engineering tradeoffs, bugs caught by our harness, and AI-assisted development workflow notes.

## License

Apache-2.0
