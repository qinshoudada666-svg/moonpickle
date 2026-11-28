///|
pub using @types {
  type DecodeLimits,
  type Instruction,
  type OpArg,
  type Opcode,
  type PickleError,
  type Value,
  all_opcodes,
}

///|
pub using @codec {type DecodedStream, decode_all_streams, opcode_histogram}

///|
pub using @vm {
  type EventKind,
  type ExecResult,
  type TensorDescriptor,
  type TraceEvent,
  extract_pytorch_tensors,
}

///|
pub using @archive {type ZipArchive, type ZipEntry, is_zip, parse_zip}

///|
pub using @scanner {
  type Finding,
  type GlobalThreat,
  type Policy,
  type ScanReport,
  type Severity,
  type Verdict,
  classify_global,
}

///|
/// Decode a single Pickle bytecode stream (Protocols 0 through 5) into structured instructions.
///
/// # Example
/// ```mbt check
/// test {
///   let stream = @moonpickle.decode(b"\x80\x04K*\x2e")
///   inspect(stream.effective_protocol(), content="4")
///   inspect(stream.instructions.length(), content="3")
/// }
/// ```
pub fn decode(
  data : BytesView,
  limits~ : DecodeLimits = DecodeLimits::default(),
) -> DecodedStream raise PickleError {
  @codec.decode_stream(data, limits~)
}

///|
/// Disassemble a Pickle bytecode stream into CPython `pickletools.dis()`-style text.
///
/// # Example
/// ```mbt check
/// test {
///   let text = @moonpickle.disassemble(b"\x80\x04K*\x2e")
///   assert_true(text.contains("BININT1 42"))
///   assert_true(text.contains("STOP"))
/// }
/// ```
pub fn disassemble(
  data : BytesView,
  limits~ : DecodeLimits = DecodeLimits::default(),
) -> String raise PickleError {
  @codec.disassemble(@codec.decode_stream(data, limits~))
}

///|
/// Symbolically execute a Pickle stream without ever executing arbitrary Python code.
///
/// # Example
/// ```mbt check
/// test {
///   let res = @moonpickle.execute(b"\x80\x04]\x94(K\x01K\x02K\x03e.")
///   inspect(res.value.to_python_repr(), content="[1, 2, 3]")
/// }
/// ```
pub fn execute(
  data : BytesView,
  limits~ : DecodeLimits = DecodeLimits::default(),
) -> ExecResult raise PickleError {
  @vm.execute_bytes(data, limits~)
}

///|
/// Encode a pure-data `Value` into a CPython-compatible framed Protocol 4 (or Protocol 5) Pickle stream.
///
/// # Example
/// ```mbt check
/// test {
///   let raw = @moonpickle.encode(
///     @moonpickle.Value::PList([
///       @moonpickle.Value::int(1),
///       @moonpickle.Value::int(2),
///     ]),
///   )
///   let res = @moonpickle.execute(raw[:])
///   inspect(res.value.to_python_repr(), content="[1, 2]")
/// }
/// ```
pub fn encode(
  value : Value,
  protocol~ : Int32 = 4,
  use_framing~ : Bool = true,
) -> Bytes raise PickleError {
  @encoder.encode(value, protocol~, use_framing~)
}

///|
/// Scan a raw Pickle stream (`.pkl`) or PyTorch ZIP archive (`.pt`/`.pth`) for CWE-502 supply-chain threats.
///
/// # Example
/// ```mbt check
/// test {
///   let report = @moonpickle.scan(b"cos\nsystem\n\x8c\x02id\x85R.")
///   inspect(report.verdict, content="MALICIOUS")
///   assert_true(report.risk_score >= 90)
/// }
/// ```
pub fn scan(
  data : BytesView,
  policy~ : Policy = Policy::PyTorchSafe,
  limits~ : DecodeLimits = DecodeLimits::default(),
) -> ScanReport raise PickleError {
  @scanner.scan(data, policy~, limits~)
}
