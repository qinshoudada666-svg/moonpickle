///|
test "decode all protocol 0-5 specialized opcodes and limits" {
  // Protocol 0 INT booleans + decimal + LONG + FLOAT (nan/inf/-inf) + UNICODE escapes + GET/PUT + PERSID
  let p0 : Bytes = b"(I01\nI00\nI-42\nL123456789012345678901L\nFnan\nFinf\nF-inf\nV\\u4f60\\u597d\\U0001f319\nS'a\\x42\\101\\t\\r\\n\\\\'\nPkey1\nlp0\ng0\n."
  let s0 = @codec.decode_stream(p0[:])
  inspect(s0.effective_protocol(), content="0")
  assert_true(@codec.disassemble(s0).contains("UNICODE"))
  let hist = @codec.opcode_histogram(s0)
  assert_true(hist.get("INT").unwrap_or(0) == 3)

  // Protocol 1-5 binary opcodes: BININT, BININT2, BINSTRING, SHORT_BINSTRING, BINFLOAT, SHORT_BINBYTES, BINBYTES, BYTEARRAY8, NEXT_BUFFER, READONLY_BUFFER, EXT1/2/4
  let p5 : Bytes = b"\x80\x05(J\xfe\xff\xff\xffM\x00\x01U\x02hiT\x02\x00\x00\x00okG?\xf0\x00\x00\x00\x00\x00\x00C\x02abB\x02\x00\x00\x00cd\x96\x02\x00\x00\x00\x00\x00\x00\x00ef\x97\x98\x82\x01\x83\x02\x00\x84\x03\x00\x00\x00l."
  let s5 = @codec.decode_stream(p5[:])
  inspect(s5.effective_protocol(), content="5")
  assert_true(@codec.disassemble(s5).contains("BYTEARRAY8"))
  assert_true(@codec.disassemble(s5).contains("READONLY_BUFFER"))

  // Multi-stream decode_all_streams
  let two = @codec.decode_all_streams(b"\x80\x04K\x01.\x80\x04K\x02."[:])
  inspect(two.length(), content="2")

  // Strict max_ops limit enforcement
  let tiny : @types.DecodeLimits = {
    ..@types.DecodeLimits::strict(),
    max_ops: 2,
  }
  try @codec.decode_stream(b"\x80\x04K\x01K\x02."[:], limits=tiny) catch {
    @types.LimitExceeded(limit="max_ops", ..) => ()
    other => fail("unexpected error: \{other}")
  } noraise {
    _ => fail("expected LimitExceeded")
  }
}
