///|
test "two's complement little-endian BigInt decoding matches Python LONG1/LONG4" {
  inspect(@codec.decode_twos_complement_le(b""), content="0")
  inspect(@codec.decode_twos_complement_le(b"\x01"), content="1")
  inspect(@codec.decode_twos_complement_le(b"\x7f"), content="127")
  inspect(@codec.decode_twos_complement_le(b"\x80\x00"), content="128")
  inspect(@codec.decode_twos_complement_le(b"\xff"), content="-1")
  inspect(@codec.decode_twos_complement_le(b"\x80"), content="-128")
  inspect(@codec.decode_twos_complement_le(b"\x7f\xff"), content="-129")
  inspect(
    @codec.decode_twos_complement_le(b"\x00\x00\x00\x00\x00\x00\x00\x00\x01"),
    content="18446744073709551616",
  )
}

///|
test "decode protocol 4 framed dictionary stream and disassemble" {
  // CPython pickle.dumps({'k': 42, 'ok': True}, protocol=4)
  let raw : Bytes = b"\x80\x04\x95\x11\x00\x00\x00\x00\x00\x00\x00\x7d\x94\x28\x8c\x01k\x94K*\x8c\x02ok\x94\x88u."
  let stream = @codec.decode_stream(raw)
  debug_inspect(stream.declared_protocol, content="Some(4)")
  inspect(stream.highest_protocol, content="4")
  inspect(stream.frame_count, content="1")
  inspect(stream.trailing_bytes, content="0")
  inspect(stream.instructions.length(), content="13")
  let dis = @codec.disassemble(stream)
  assert_true(dis.contains("PROTO 4"))
  assert_true(dis.contains("FRAME 17"))
  assert_true(dis.contains("SHORT_BINUNICODE 'k'"))
  assert_true(dis.contains("BININT1 42"))
  assert_true(dis.contains("NEWTRUE"))
  assert_true(dis.contains("STOP"))
}

///|
test "decode protocol 0 escapes, bools, and GLOBAL" {
  // GLOBAL os\nsystem\n STRING 'echo hi\\n'\n TUPLE1? (use MARK .. TUPLE REDUCE STOP)
  let raw : Bytes = b"cos\nsystem\n(S'echo hi\\n'\ntR."
  let stream = @codec.decode_stream(raw)
  inspect(stream.effective_protocol(), content="0")
  inspect(stream.instructions.length(), content="6")
  debug_inspect(
    stream.instructions[0].arg,
    content="PairArg(\"os\", \"system\")",
  )
  debug_inspect(stream.instructions[2].arg, content="StrArg(\"echo hi\\n\")")
}

///|
test "decoder enforces bounds and rejects truncated/invalid payloads cleanly" {
  try @codec.decode_stream(b"\x80\x09.") catch {
    @types.InvalidProtocol(version=9, ..) => ()
    other => fail("unexpected error: \{other}")
  } noraise {
    _ => fail("expected InvalidProtocol")
  }

  try
    @codec.decode_stream(b"\x80\x04\x95\xff\x00\x00\x00\x00\x00\x00\x00.")
  catch {
    @types.UnexpectedEof(..) => ()
    other => fail("unexpected error: \{other}")
  } noraise {
    _ => fail("expected UnexpectedEof for oversized FRAME")
  }
}
