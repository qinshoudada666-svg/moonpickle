///|
fn build_stored_zip(entries : Array[(String, Bytes)]) -> Bytes {
  let out = @buffer.Buffer(capacity=256)
  let offsets : Array[Int32] = []
  for pair in entries {
    let (name, payload) = pair
    offsets.push(out.length())
    out.write_bytesview(b"PK\x03\x04"[:])
    out.write_uint16_le(20U.to_uint16()) // version needed
    out.write_uint16_le(0U.to_uint16()) // flags
    out.write_uint16_le(0U.to_uint16()) // STORED
    out.write_uint16_le(0U.to_uint16()) // mod time
    out.write_uint16_le(0U.to_uint16()) // mod date
    out.write_uint_le(0U) // crc32
    out.write_uint_le(payload.length().reinterpret_as_uint())
    out.write_uint_le(payload.length().reinterpret_as_uint())
    out.write_uint16_le(name.length().reinterpret_as_uint().to_uint16())
    out.write_uint16_le(0U.to_uint16()) // extra len
    out.write_string_utf8(name)
    out.write_bytesview(payload[:])
  }
  let cd_start = out.length()
  for i, pair in entries {
    let (name, payload) = pair
    out.write_bytesview(b"PK\x01\x02"[:])
    out.write_uint16_le(20U.to_uint16())
    out.write_uint16_le(20U.to_uint16())
    out.write_uint16_le(0U.to_uint16())
    out.write_uint16_le(0U.to_uint16())
    out.write_uint16_le(0U.to_uint16())
    out.write_uint16_le(0U.to_uint16())
    out.write_uint_le(0U)
    out.write_uint_le(payload.length().reinterpret_as_uint())
    out.write_uint_le(payload.length().reinterpret_as_uint())
    out.write_uint16_le(name.length().reinterpret_as_uint().to_uint16())
    out.write_uint16_le(0U.to_uint16())
    out.write_uint16_le(0U.to_uint16())
    out.write_uint16_le(0U.to_uint16())
    out.write_uint16_le(0U.to_uint16())
    out.write_uint_le(0U)
    out.write_uint_le(offsets[i].reinterpret_as_uint())
    out.write_string_utf8(name)
  }
  let cd_size = out.length() - cd_start
  out.write_bytesview(b"PK\x05\x06"[:])
  out.write_uint16_le(0U.to_uint16())
  out.write_uint16_le(0U.to_uint16())
  out.write_uint16_le(entries.length().reinterpret_as_uint().to_uint16())
  out.write_uint16_le(entries.length().reinterpret_as_uint().to_uint16())
  out.write_uint_le(cd_size.reinterpret_as_uint())
  out.write_uint_le(cd_start.reinterpret_as_uint())
  out.write_uint16_le(0U.to_uint16())
  out.to_bytes()
}

///|
test "parse synthetic PyTorch ZIP archive and extract stored data.pkl" {
  let pkl : Bytes = b"\x80\x04}\x94."
  let zip = build_stored_zip([
    ("archive/version", b"3\n"),
    ("archive/data.pkl", pkl),
  ])
  assert_true(@archive.is_zip(zip[:]))
  let parsed = @archive.parse_zip(zip[:])
  inspect(parsed.entries.length(), content="2")
  inspect(parsed.anomalies.length(), content="0")
  let pkls = parsed.pickle_entries()
  inspect(pkls.length(), content="1")
  inspect(pkls[0].name, content="archive/data.pkl")
  assert_eq(pkls[0].read_stored(zip[:]).to_owned(), pkl)
}

///|
test "detect duplicate data.pkl shadowing and trailing polyglot bytes" {
  let zip = build_stored_zip([
    ("archive/data.pkl", b"\x80\x04}."),
    ("archive/data.pkl", b"cos\nsystem\n."),
  ])
  let with_tail = zip + b"EXTRA_POLYGLOT"
  let parsed = @archive.parse_zip(with_tail[:])
  assert_true(parsed.trailing_bytes > 0)
  assert_true(parsed.anomalies.length() >= 2)
}
