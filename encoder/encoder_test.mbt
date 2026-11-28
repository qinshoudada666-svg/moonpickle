///|
test "two's complement BigInt encode/decode roundtrip on boundary values" {
  let samples = [
    "0", "1", "-1", "127", "128", "-128", "-129", "255", "256", "-256", "-32768",
    "-32769", "2147483647", "-2147483648", "9223372036854775807", "-9223372036854775808",
    "1234567890123456789012345678901234567890", "-9999999999999999999999999999999999999999",
  ]
  for s in samples {
    let n = @string.parse_bigint(s)
    let raw = @encoder.encode_twos_complement_le(n)
    let decoded = @codec.decode_twos_complement_le(raw[:])
    assert_eq(decoded, n)
  }
}

///|
test "protocol 4 full composite value roundtrip through VM" {
  let big = @string.parse_bigint("340282366920938463463374607431768211456")
  let neg_big = -big
  let val = @types.PDict([
    (@types.PStr("none"), @types.PNone),
    (
      @types.PStr("bools"),
      @types.PTuple([@types.PBool(true), @types.PBool(false)]),
    ),
    (
      @types.PStr("ints"),
      @types.PList([
        @types.Value::int(0),
        @types.Value::int(255),
        @types.Value::int(65535),
        @types.Value::int(-100000),
        @types.PInt(big),
        @types.PInt(neg_big),
      ]),
    ),
    (@types.PStr("float"), @types.PFloat(-3.141592653589793)),
    (@types.PStr("unicode"), @types.PStr("你好 MoonBit 🌙")),
    (@types.PStr("bytes"), @types.PBytes(b"\x00\x01\xfe\xff")),
    (
      @types.PStr("set"),
      @types.PSet([@types.Value::int(1), @types.Value::int(2)]),
    ),
    (
      @types.PStr("frozenset"),
      @types.PFrozenSet([@types.PStr("a"), @types.PStr("b")]),
    ),
  ])
  let bytes = @encoder.encode(val)
  let res = @vm.execute_bytes(bytes[:])
  assert_eq(res.value, val)
  inspect(res.stream.effective_protocol(), content="4")
  inspect(res.stream.frame_count, content="1")
}

///|
test "encoder rejects dangerous symbolic callable nodes by default" {
  let dangerous = @types.PReduce(
    callable=@types.PGlobal(module_name="os", qualname="system"),
    args=@types.PTuple([@types.PStr("id")]),
  )
  try @encoder.encode(dangerous) catch {
    @types.EncodeUnsupported(..) => ()
    other => fail("unexpected error: \{other}")
  } noraise {
    _ => fail("expected EncodeUnsupported")
  }
}
