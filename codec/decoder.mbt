///|
/// Parsed metadata and instruction list for a single Pickle bytecode stream (terminated by `STOP`).
#derive(Debug, Eq)
pub(all) struct DecodedStream {
  instructions : Array[@types.Instruction]
  declared_protocol : Int32?
  highest_protocol : Int32
  bytes_consumed : Int32
  trailing_bytes : Int32
  frame_count : Int32
}

///|
/// Return the effective protocol version (`declared_protocol` or inferred `highest_protocol`).
pub fn DecodedStream::effective_protocol(self : DecodedStream) -> Int32 {
  match self.declared_protocol {
    Some(p) => if p > self.highest_protocol { p } else { self.highest_protocol }
    None => self.highest_protocol
  }
}

///|
/// Decode a single Pickle stream starting at `start_offset` (default `0`) up to its `STOP` opcode.
pub fn decode_stream(
  data : BytesView,
  limits~ : @types.DecodeLimits = @types.DecodeLimits::default(),
  start_offset~ : Int32 = 0,
) -> DecodedStream raise @types.PickleError {
  let len = data.length()
  if start_offset < 0 || start_offset > len {
    raise @types.UnexpectedEof(
      offset=start_offset,
      context="start offset out of bounds",
    )
  }
  let mut pos = start_offset
  let instructions : Array[@types.Instruction] = []
  let mut declared_protocol : Int32? = None
  let mut highest_protocol : Int32 = 0
  let mut frame_count : Int32 = 0

  while pos < len {
    if instructions.length() >= limits.max_ops {
      raise @types.LimitExceeded(
        offset=pos,
        limit="max_ops",
        value=instructions.length(),
      )
    }
    let op_offset = pos
    let raw_byte = data[pos]
    pos += 1
    let opcode = match @types.Opcode::from_byte(raw_byte) {
      Some(op) => op
      None => raise @types.UnknownOpcode(offset=op_offset, byte=raw_byte)
    }
    let op_proto = opcode.min_protocol()
    if op_proto > highest_protocol {
      highest_protocol = op_proto
    }
    let (arg, next_pos) = read_operand(data, pos, op_offset, opcode, limits)
    match opcode {
      @types.Proto =>
        match arg {
          @types.IntArg(v) => {
            if v < 0 || v > 5 {
              raise @types.InvalidProtocol(offset=op_offset, version=v)
            }
            declared_protocol = Some(v)
            if v > highest_protocol {
              highest_protocol = v
            }
          }
          _ => ()
        }
      @types.Frame => frame_count += 1
      _ => ()
    }
    let inst : @types.Instruction = {
      offset: op_offset,
      length: next_pos - op_offset,
      opcode,
      arg,
      proto: op_proto,
    }
    instructions.push(inst)
    pos = next_pos
    if opcode is @types.Stop {
      return {
        instructions,
        declared_protocol,
        highest_protocol,
        bytes_consumed: pos - start_offset,
        trailing_bytes: len - pos,
        frame_count,
      }
    }
  }
  raise @types.MissingStop(offset=pos)
}

///|
/// Decode all concatenated Pickle streams present in `data` (useful for polyglot/multi-stream inspection).
pub fn decode_all_streams(
  data : BytesView,
  limits~ : @types.DecodeLimits = @types.DecodeLimits::default(),
) -> Array[DecodedStream] raise @types.PickleError {
  let streams : Array[DecodedStream] = []
  let mut offset : Int32 = 0
  let len = data.length()
  while offset < len {
    let stream = decode_stream(data, limits~, start_offset=offset)
    streams.push(stream)
    offset += stream.bytes_consumed
  }
  streams
}

///|
/// Decode signed little-endian two's-complement bytes (CPython `LONG1`/`LONG4` representation) into `BigInt`.
pub fn decode_twos_complement_le(raw : BytesView) -> @bigint.BigInt {
  let n = raw.length()
  if n == 0 {
    return @bigint.BigInt::from_int(0)
  }
  let be = Bytes::makei(n, i => raw[n - 1 - i])
  let unsigned = @bigint.BigInt::from_octets(be)
  let msb = raw[n - 1].to_int()
  if (msb & 0x80) != 0 {
    let modulus = @bigint.BigInt::from_int(1) << (8 * n)
    unsigned - modulus
  } else {
    unsigned
  }
}

///|
fn read_operand(
  data : BytesView,
  pos : Int32,
  op_offset : Int32,
  opcode : @types.Opcode,
  limits : @types.DecodeLimits,
) -> (@types.OpArg, Int32) raise @types.PickleError {
  match opcode {
    // No-argument opcodes
    @types.NoneOp
    | @types.NewTrue
    | @types.NewFalse
    | @types.EmptyList
    | @types.Append
    | @types.Appends
    | @types.List
    | @types.EmptyTuple
    | @types.Tuple
    | @types.Tuple1
    | @types.Tuple2
    | @types.Tuple3
    | @types.EmptyDict
    | @types.Dict
    | @types.SetItem
    | @types.SetItems
    | @types.EmptySet
    | @types.AddItems
    | @types.FrozenSet
    | @types.Pop
    | @types.Dup
    | @types.Mark
    | @types.PopMark
    | @types.Memoize
    | @types.StackGlobal
    | @types.Reduce
    | @types.Build
    | @types.Obj
    | @types.NewObj
    | @types.NewObjEx
    | @types.Stop
    | @types.BinPersId
    | @types.NextBuffer
    | @types.ReadOnlyBuffer => (@types.NoArg, pos)

    // 1-byte unsigned integer
    @types.BinInt1
    | @types.BinGet
    | @types.BinPut
    | @types.Proto
    | @types.Ext1 => {
      let (v, next) = read_u8(data, pos, opcode.name())
      if opcode is @types.Ext1 && v <= 0 {
        raise @types.InvalidArgument(
          offset=op_offset,
          opcode="EXT1",
          detail="extension code must be > 0",
        )
      }
      (@types.IntArg(v), next)
    }

    // 2-byte little-endian unsigned integer
    @types.BinInt2 | @types.Ext2 => {
      let (v, next) = read_u16_le(data, pos, opcode.name())
      if opcode is @types.Ext2 && v <= 0 {
        raise @types.InvalidArgument(
          offset=op_offset,
          opcode="EXT2",
          detail="extension code must be > 0",
        )
      }
      (@types.IntArg(v), next)
    }

    // 4-byte little-endian signed integer
    @types.BinInt | @types.Ext4 => {
      let (v, next) = read_i32_le(data, pos, opcode.name())
      if opcode is @types.Ext4 && v <= 0 {
        raise @types.InvalidArgument(
          offset=op_offset,
          opcode="EXT4",
          detail="extension code must be > 0",
        )
      }
      (@types.IntArg(v), next)
    }

    // 4-byte little-endian unsigned integer (memo index)
    @types.LongBinGet | @types.LongBinPut => {
      let (u, next) = read_u32_le(data, pos, opcode.name())
      if u > 0x7fff_ffffU {
        raise @types.LimitExceeded(
          offset=op_offset,
          limit="memo_key",
          value=0x7fff_ffff,
        )
      }
      (@types.IntArg(u.reinterpret_as_int()), next)
    }

    // 8-byte little-endian unsigned integer (FRAME)
    @types.Frame => {
      let (v, next) = read_u64_le(data, pos, "FRAME")
      let remaining = (data.length() - next).to_int64().reinterpret_as_uint64()
      if v > remaining {
        raise @types.UnexpectedEof(
          offset=op_offset,
          context="FRAME length \{v} exceeds remaining stream bytes (\{remaining})",
        )
      }
      (@types.UInt64Arg(v), next)
    }

    // Protocol 0 ASCII integer / bool ("00" -> False, "01" -> True)
    @types.Int => {
      let (line, next) = read_ascii_line(data, pos, "INT")
      if line == "00" {
        (@types.BoolArg(false), next)
      } else if line == "01" {
        (@types.BoolArg(true), next)
      } else {
        let n = parse_decimal_bigint(line, op_offset, "INT")
        (@types.BigIntArg(n), next)
      }
    }

    // Protocol 0 ASCII decimal long (optional trailing 'L')
    @types.Long => {
      let (line, next) = read_ascii_line(data, pos, "LONG")
      let trimmed = if line.has_suffix("L") {
        line[:line.length() - 1].to_owned()
      } else {
        line
      }
      let n = parse_decimal_bigint(trimmed, op_offset, "LONG")
      (@types.BigIntArg(n), next)
    }

    // Protocol 2 LONG1 / LONG4
    @types.Long1 => {
      let (n, p1) = read_u8(data, pos, "LONG1")
      let (slice, p2) = read_slice(data, p1, n, limits, "LONG1")
      (@types.BigIntArg(decode_twos_complement_le(slice)), p2)
    }
    @types.Long4 => {
      let (n, p1) = read_i32_le(data, pos, "LONG4")
      if n < 0 {
        raise @types.InvalidArgument(
          offset=op_offset,
          opcode="LONG4",
          detail="negative byte length \{n}",
        )
      }
      let (slice, p2) = read_slice(data, p1, n, limits, "LONG4")
      (@types.BigIntArg(decode_twos_complement_le(slice)), p2)
    }

    // Protocol 0 / 1 Floats
    @types.Float => {
      let (line, next) = read_ascii_line(data, pos, "FLOAT")
      let f = parse_pickle_float(line, op_offset)
      (@types.FloatArg(f), next)
    }
    @types.BinFloat => {
      let (f, next) = read_f64_be(data, pos, "BINFLOAT")
      (@types.FloatArg(f), next)
    }

    // Protocol 0/1/4 Strings & Unicode
    @types.StringOp => {
      let (raw, next) = read_line_bytes(data, pos, "STRING")
      let s = decode_python_quoted_string(raw, op_offset)
      (@types.StrArg(s), next)
    }
    @types.BinString => {
      let (n, p1) = read_i32_le(data, pos, "BINSTRING")
      if n < 0 {
        raise @types.InvalidArgument(
          offset=op_offset,
          opcode="BINSTRING",
          detail="negative length \{n}",
        )
      }
      let (slice, p2) = read_slice(data, p1, n, limits, "BINSTRING")
      (@types.StrArg(decode_latin1_or_utf8(slice)), p2)
    }
    @types.ShortBinString => {
      let (n, p1) = read_u8(data, pos, "SHORT_BINSTRING")
      let (slice, p2) = read_slice(data, p1, n, limits, "SHORT_BINSTRING")
      (@types.StrArg(decode_latin1_or_utf8(slice)), p2)
    }
    @types.Unicode => {
      let (raw, next) = read_line_bytes(data, pos, "UNICODE")
      let s = decode_raw_unicode_escape(raw, op_offset)
      (@types.StrArg(s), next)
    }
    @types.ShortBinUnicode => {
      let (n, p1) = read_u8(data, pos, "SHORT_BINUNICODE")
      let (slice, p2) = read_slice(data, p1, n, limits, "SHORT_BINUNICODE")
      let s = decode_utf8_checked(slice, op_offset)
      (@types.StrArg(s), p2)
    }
    @types.BinUnicode => {
      let (u, p1) = read_u32_le(data, pos, "BINUNICODE")
      let n = check_len_u32(u, limits, op_offset, "BINUNICODE")
      let (slice, p2) = read_slice(data, p1, n, limits, "BINUNICODE")
      let s = decode_utf8_checked(slice, op_offset)
      (@types.StrArg(s), p2)
    }
    @types.BinUnicode8 => {
      let (u, p1) = read_u64_le(data, pos, "BINUNICODE8")
      let n = check_len_u64(u, limits, op_offset, "BINUNICODE8")
      let (slice, p2) = read_slice(data, p1, n, limits, "BINUNICODE8")
      let s = decode_utf8_checked(slice, op_offset)
      (@types.StrArg(s), p2)
    }

    // Bytes & ByteArray
    @types.ShortBinBytes => {
      let (n, p1) = read_u8(data, pos, "SHORT_BINBYTES")
      let (slice, p2) = read_slice(data, p1, n, limits, "SHORT_BINBYTES")
      (@types.BytesArg(slice.to_owned()), p2)
    }
    @types.BinBytes => {
      let (u, p1) = read_u32_le(data, pos, "BINBYTES")
      let n = check_len_u32(u, limits, op_offset, "BINBYTES")
      let (slice, p2) = read_slice(data, p1, n, limits, "BINBYTES")
      (@types.BytesArg(slice.to_owned()), p2)
    }
    @types.BinBytes8 | @types.ByteArray8 => {
      let (u, p1) = read_u64_le(data, pos, opcode.name())
      let n = check_len_u64(u, limits, op_offset, opcode.name())
      let (slice, p2) = read_slice(data, p1, n, limits, opcode.name())
      (@types.BytesArg(slice.to_owned()), p2)
    }

    // Protocol 0 memo GET / PUT
    @types.Get | @types.Put => {
      let (line, next) = read_ascii_line(data, pos, opcode.name())
      let v = @string.parse_int(line) catch {
        _ =>
          raise @types.InvalidArgument(
            offset=op_offset,
            opcode=opcode.name(),
            detail="invalid decimal memo index '\{line}'",
          )
      }
      (@types.IntArg(v), next)
    }

    // GLOBAL / INST: two newline-terminated lines
    @types.Global | @types.Inst => {
      let (mod_name, p1) = read_utf8_line(data, pos, opcode.name())
      let (qual_name, p2) = read_utf8_line(data, p1, opcode.name())
      (@types.PairArg(mod_name, qual_name), p2)
    }

    // PERSID: single newline-terminated line
    @types.PersId => {
      let (id, next) = read_utf8_line(data, pos, "PERSID")
      (@types.StrArg(id), next)
    }
  }
}

///|
fn read_u8(
  data : BytesView,
  pos : Int32,
  op : String,
) -> (Int32, Int32) raise @types.PickleError {
  if pos + 1 > data.length() {
    raise @types.UnexpectedEof(offset=pos, context="\{op} expected 1 byte")
  }
  (data[pos].to_int(), pos + 1)
}

///|
fn read_u16_le(
  data : BytesView,
  pos : Int32,
  op : String,
) -> (Int32, Int32) raise @types.PickleError {
  if pos + 2 > data.length() {
    raise @types.UnexpectedEof(offset=pos, context="\{op} expected 2 bytes")
  }
  let v = data[pos].to_int() | (data[pos + 1].to_int() << 8)
  (v, pos + 2)
}

///|
fn read_u32_le(
  data : BytesView,
  pos : Int32,
  op : String,
) -> (UInt32, Int32) raise @types.PickleError {
  if pos + 4 > data.length() {
    raise @types.UnexpectedEof(offset=pos, context="\{op} expected 4 bytes")
  }
  let b0 = data[pos].to_uint()
  let b1 = data[pos + 1].to_uint()
  let b2 = data[pos + 2].to_uint()
  let b3 = data[pos + 3].to_uint()
  let v = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
  (v, pos + 4)
}

///|
fn read_i32_le(
  data : BytesView,
  pos : Int32,
  op : String,
) -> (Int32, Int32) raise @types.PickleError {
  let (u, next) = read_u32_le(data, pos, op)
  (u.reinterpret_as_int(), next)
}

///|
fn read_u64_le(
  data : BytesView,
  pos : Int32,
  op : String,
) -> (UInt64, Int32) raise @types.PickleError {
  if pos + 8 > data.length() {
    raise @types.UnexpectedEof(offset=pos, context="\{op} expected 8 bytes")
  }
  let mut acc : UInt64 = 0UL
  for i in 0..<8 {
    let b = data[pos + i].to_int64().reinterpret_as_uint64()
    acc = acc | (b << (i * 8))
  }
  (acc, pos + 8)
}

///|
fn read_f64_be(
  data : BytesView,
  pos : Int32,
  op : String,
) -> (Double, Int32) raise @types.PickleError {
  if pos + 8 > data.length() {
    raise @types.UnexpectedEof(offset=pos, context="\{op} expected 8 bytes")
  }
  let mut bits : UInt64 = 0UL
  for i in 0..<8 {
    let b = data[pos + i].to_int64().reinterpret_as_uint64()
    bits = (bits << 8) | b
  }
  (bits.reinterpret_as_double(), pos + 8)
}

///|
fn check_len_u32(
  u : UInt32,
  limits : @types.DecodeLimits,
  offset : Int32,
  op : String,
) -> Int32 raise @types.PickleError {
  let max_u = limits.max_bytes_len.reinterpret_as_uint()
  if u > max_u {
    raise @types.LimitExceeded(
      offset~,
      limit="max_bytes_len (\{op})",
      value=limits.max_bytes_len,
    )
  }
  u.reinterpret_as_int()
}

///|
fn check_len_u64(
  u : UInt64,
  limits : @types.DecodeLimits,
  offset : Int32,
  op : String,
) -> Int32 raise @types.PickleError {
  let max_u = limits.max_bytes_len.to_int64().reinterpret_as_uint64()
  if u > max_u {
    raise @types.LimitExceeded(
      offset~,
      limit="max_bytes_len (\{op})",
      value=limits.max_bytes_len,
    )
  }
  u.to_int()
}

///|
fn read_slice(
  data : BytesView,
  pos : Int32,
  n : Int32,
  limits : @types.DecodeLimits,
  op : String,
) -> (BytesView, Int32) raise @types.PickleError {
  if n > limits.max_bytes_len {
    raise @types.LimitExceeded(
      offset=pos,
      limit="max_bytes_len (\{op})",
      value=n,
    )
  }
  if pos + n > data.length() {
    raise @types.UnexpectedEof(
      offset=pos,
      context="\{op} expected \{n} payload bytes",
    )
  }
  (data[pos:pos + n], pos + n)
}

///|
fn read_line_bytes(
  data : BytesView,
  pos : Int32,
  op : String,
) -> (BytesView, Int32) raise @types.PickleError {
  let len = data.length()
  let mut i = pos
  while i < len {
    if data[i] == b'\n' {
      let end = if i > pos && data[i - 1] == b'\r' { i - 1 } else { i }
      return (data[pos:end], i + 1)
    }
    i += 1
  }
  raise @types.UnexpectedEof(
    offset=pos,
    context="\{op} missing terminating newline",
  )
}

///|
fn read_ascii_line(
  data : BytesView,
  pos : Int32,
  op : String,
) -> (String, Int32) raise @types.PickleError {
  let (raw, next) = read_line_bytes(data, pos, op)
  let sb = StringBuilder()
  for i in 0..<raw.length() {
    let b = raw[i].to_int()
    if b > 0x7f {
      raise @types.InvalidArgument(
        offset=pos + i,
        opcode=op,
        detail="non-ASCII byte in line operand",
      )
    }
    sb.write_char(Int32::unsafe_to_char(b))
  }
  (sb.to_string(), next)
}

///|
fn read_utf8_line(
  data : BytesView,
  pos : Int32,
  op : String,
) -> (String, Int32) raise @types.PickleError {
  let (raw, next) = read_line_bytes(data, pos, op)
  let s = decode_utf8_checked(raw, pos)
  (s, next)
}

///|
fn decode_utf8_checked(
  raw : BytesView,
  offset : Int32,
) -> String raise @types.PickleError {
  @utf8.decode(raw) catch {
    _ => raise @types.InvalidUtf8(offset~, detail="malformed UTF-8 sequence")
  }
}

///|
fn decode_latin1_or_utf8(raw : BytesView) -> String {
  @utf8.decode(raw) catch {
    _ => {
      let sb = StringBuilder()
      for i in 0..<raw.length() {
        sb.write_char(Int32::unsafe_to_char(raw[i].to_int()))
      }
      sb.to_string()
    }
  }
}

///|
fn parse_decimal_bigint(
  s : String,
  offset : Int32,
  op : String,
) -> @bigint.BigInt raise @types.PickleError {
  @string.parse_bigint(s) catch {
    _ =>
      raise @types.InvalidArgument(
        offset~,
        opcode=op,
        detail="invalid decimal integer '\{s}'",
      )
  }
}

///|
fn parse_pickle_float(
  s : String,
  offset : Int32,
) -> Double raise @types.PickleError {
  let lower = s.to_lower()
  if lower == "nan" || lower == "+nan" || lower == "-nan" {
    return @double.not_a_number
  }
  if lower == "inf" ||
    lower == "+inf" ||
    lower == "infinity" ||
    lower == "+infinity" {
    return @double.infinity
  }
  if lower == "-inf" || lower == "-infinity" {
    return @double.neg_infinity
  }
  @string.parse_double(s) catch {
    _ =>
      raise @types.InvalidArgument(
        offset~,
        opcode="FLOAT",
        detail="invalid float literal '\{s}'",
      )
  }
}

///|
fn hex_val(b : Int32) -> Int32? {
  if b >= 0x30 && b <= 0x39 {
    Some(b - 0x30)
  } else if b >= 0x61 && b <= 0x66 {
    Some(b - 0x61 + 10)
  } else if b >= 0x41 && b <= 0x46 {
    Some(b - 0x41 + 10)
  } else {
    None
  }
}

///|
/// Decode a Protocol 0 Python quoted string literal (opcode `STRING`).
fn decode_python_quoted_string(
  raw : BytesView,
  offset : Int32,
) -> String raise @types.PickleError {
  let len = raw.length()
  if len < 2 {
    raise @types.InvalidArgument(
      offset~,
      opcode="STRING",
      detail="unquoted string operand",
    )
  }
  let quote = raw[0]
  if (quote != b'\'' && quote != b'"') || raw[len - 1] != quote {
    raise @types.InvalidArgument(
      offset~,
      opcode="STRING",
      detail="mismatched quotes in STRING operand",
    )
  }
  let inner = raw[1:len - 1]
  let out : Array[Byte] = []
  let mut i = 0
  let n = inner.length()
  while i < n {
    let b = inner[i]
    if b != b'\\' {
      out.push(b)
      i += 1
      continue
    }
    i += 1
    if i >= n {
      raise @types.InvalidArgument(
        offset~,
        opcode="STRING",
        detail="trailing backslash escape",
      )
    }
    let esc = inner[i]
    match esc {
      b'\\' => {
        out.push(b'\\')
        i += 1
      }
      b'\'' => {
        out.push(b'\'')
        i += 1
      }
      b'"' => {
        out.push(b'"')
        i += 1
      }
      b'n' => {
        out.push(b'\n')
        i += 1
      }
      b'r' => {
        out.push(b'\r')
        i += 1
      }
      b't' => {
        out.push(b'\t')
        i += 1
      }
      b'a' => {
        out.push(b'\x07')
        i += 1
      }
      b'b' => {
        out.push(b'\x08')
        i += 1
      }
      b'f' => {
        out.push(b'\x0c')
        i += 1
      }
      b'v' => {
        out.push(b'\x0b')
        i += 1
      }
      b'x' => {
        if i + 2 >= n {
          raise @types.InvalidArgument(
            offset~,
            opcode="STRING",
            detail="truncated \\x escape",
          )
        }
        match (hex_val(inner[i + 1].to_int()), hex_val(inner[i + 2].to_int())) {
          (Some(hi), Some(lo)) => {
            out.push(((hi << 4) | lo).to_byte())
            i += 3
          }
          _ =>
            raise @types.InvalidArgument(
              offset~,
              opcode="STRING",
              detail="invalid hex digits in \\x escape",
            )
        }
      }
      _ => {
        let code = esc.to_int()
        if code >= 0x30 && code <= 0x37 {
          // Octal escape up to 3 digits
          let mut val = code - 0x30
          i += 1
          let mut digits = 1
          while digits < 3 && i < n {
            let d = inner[i].to_int()
            if d >= 0x30 && d <= 0x37 {
              val = val * 8 + (d - 0x30)
              i += 1
              digits += 1
            } else {
              break
            }
          }
          out.push((val & 0xff).to_byte())
        } else {
          out.push(b'\\')
          out.push(esc)
          i += 1
        }
      }
    }
  }
  decode_latin1_or_utf8(Bytes::from_array(out))
}

///|
/// Decode CPython Protocol 0 `raw-unicode-escape` operand (opcode `UNICODE`).
fn decode_raw_unicode_escape(
  raw : BytesView,
  offset : Int32,
) -> String raise @types.PickleError {
  let sb = StringBuilder()
  let n = raw.length()
  let mut i = 0
  while i < n {
    if raw[i] != b'\\' {
      sb.write_char(Int32::unsafe_to_char(raw[i].to_int()))
      i += 1
      continue
    }
    // Count consecutive backslashes (CPython raw-unicode-escape rule)
    let mut slashes = 0
    while i + slashes < n && raw[i + slashes] == b'\\' {
      slashes += 1
    }
    if slashes % 2 == 1 && i + slashes < n {
      let tag = raw[i + slashes]
      if tag == b'u' && i + slashes + 4 < n {
        // Emit preceding pairs of backslashes verbatim
        for _ in 0..<(slashes - 1) {
          sb.write_char('\\')
        }
        let cp = parse_hex_codepoint(raw, i + slashes + 1, 4, offset)
        sb.write_char(Int32::unsafe_to_char(cp))
        i = i + slashes + 5
        continue
      } else if tag == b'U' && i + slashes + 8 < n {
        for _ in 0..<(slashes - 1) {
          sb.write_char('\\')
        }
        let cp = parse_hex_codepoint(raw, i + slashes + 1, 8, offset)
        if cp < 0 || cp > 0x10ffff {
          raise @types.InvalidArgument(
            offset~,
            opcode="UNICODE",
            detail="Unicode code point out of range",
          )
        }
        sb.write_char(Int32::unsafe_to_char(cp))
        i = i + slashes + 9
        continue
      }
    }
    for _ in 0..<slashes {
      sb.write_char('\\')
    }
    i += slashes
  }
  sb.to_string()
}

///|
fn parse_hex_codepoint(
  raw : BytesView,
  start : Int32,
  digits : Int32,
  offset : Int32,
) -> Int32 raise @types.PickleError {
  let mut acc : Int32 = 0
  for k in 0..<digits {
    match hex_val(raw[start + k].to_int()) {
      Some(d) => acc = (acc << 4) | d
      None =>
        raise @types.InvalidArgument(
          offset~,
          opcode="UNICODE",
          detail="invalid hex digit in unicode escape",
        )
    }
  }
  acc
}
