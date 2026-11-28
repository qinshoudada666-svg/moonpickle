///|
/// Encode a signed `BigInt` into minimal little-endian two's-complement bytes
/// matching CPython's `pickle.encode_long()` (`LONG1` / `LONG4`).
pub fn encode_twos_complement_le(n : @bigint.BigInt) -> Bytes {
  if n.is_zero() {
    return b""
  }
  let zero = @bigint.BigInt::from_int(0)
  if n > zero {
    let be = n.to_octets()
    let len = be.length()
    let needs_pad = (be[0].to_int() & 0x80) != 0
    if needs_pad {
      Bytes::makei(len + 1, i => {
        if i == len {
          b'\x00'
        } else {
          be[len - 1 - i]
        }
      })
    } else {
      Bytes::makei(len, i => be[len - 1 - i])
    }
  } else {
    let abs_minus_1 = -n - @bigint.BigInt::from_int(1)
    let byte_len = abs_minus_1.bit_length() / 8 + 1
    let modulus = @bigint.BigInt::from_int(1) << (8 * byte_len)
    let twos = modulus + n
    let be = twos.to_octets(length=byte_len)
    Bytes::makei(byte_len, i => be[byte_len - 1 - i])
  }
}

///|
/// Encode a safe pure-data `Value` into a CPython-compatible Protocol 4 (default) or Protocol 5
/// framed binary Pickle stream.
///
/// By default, callable/code-execution AST nodes (`PGlobal`, `PReduce`, `PNewObj`, etc.) are
/// rejected with `EncodeUnsupported` so encoded outputs remain inert and CWE-502 safe.
pub fn encode(
  value : @types.Value,
  protocol~ : Int32 = 4,
  use_framing~ : Bool = true,
  max_depth~ : Int32 = 256,
) -> Bytes raise @types.PickleError {
  if protocol != 4 && protocol != 5 {
    raise @types.InvalidProtocol(offset=0, version=protocol)
  }
  let body = @buffer.Buffer(capacity=128)
  write_value(value, body, protocol, max_depth)
  body.write_byte(@types.Stop.to_byte())
  let body_bytes = body.to_bytes()

  let out = @buffer.Buffer(capacity=body_bytes.length() + 16)
  out.write_byte(@types.Proto.to_byte())
  out.write_byte(protocol.to_byte())
  if use_framing {
    out.write_byte(@types.Frame.to_byte())
    out.write_uint64_le(body_bytes.length().to_int64().reinterpret_as_uint64())
  }
  out.write_bytesview(body_bytes[:])
  out.to_bytes()
}

///|
fn write_value(
  v : @types.Value,
  buf : @buffer.Buffer,
  protocol : Int32,
  depth : Int32,
) -> Unit raise @types.PickleError {
  if depth <= 0 {
    raise @types.LimitExceeded(offset=0, limit="encode_max_depth", value=0)
  }
  let next = depth - 1
  match v {
    @types.PNone => buf.write_byte(@types.NoneOp.to_byte())
    @types.PBool(true) => buf.write_byte(@types.NewTrue.to_byte())
    @types.PBool(false) => buf.write_byte(@types.NewFalse.to_byte())
    @types.PInt(n) => write_int(n, buf)
    @types.PFloat(f) => {
      buf.write_byte(@types.BinFloat.to_byte())
      buf.write_double_be(f)
    }
    @types.PStr(s) => write_unicode(s, buf)
    @types.PBytes(bs) => write_bytes(bs, buf)
    @types.PByteArray(bs) =>
      if protocol >= 5 {
        buf.write_byte(@types.ByteArray8.to_byte())
        buf.write_uint64_le(bs.length().to_int64().reinterpret_as_uint64())
        buf.write_bytesview(bs[:])
      } else {
        raise @types.EncodeUnsupported(
          detail="PByteArray requires protocol=5 (BYTEARRAY8)",
        )
      }
    @types.PList(xs) => {
      buf.write_byte(@types.EmptyList.to_byte())
      if xs.length() == 1 {
        write_value(xs[0], buf, protocol, next)
        buf.write_byte(@types.Append.to_byte())
      } else if xs.length() > 1 {
        buf.write_byte(@types.Mark.to_byte())
        for x in xs {
          write_value(x, buf, protocol, next)
        }
        buf.write_byte(@types.Appends.to_byte())
      }
    }
    @types.PTuple(xs) =>
      match xs.length() {
        0 => buf.write_byte(@types.EmptyTuple.to_byte())
        1 => {
          write_value(xs[0], buf, protocol, next)
          buf.write_byte(@types.Tuple1.to_byte())
        }
        2 => {
          write_value(xs[0], buf, protocol, next)
          write_value(xs[1], buf, protocol, next)
          buf.write_byte(@types.Tuple2.to_byte())
        }
        3 => {
          write_value(xs[0], buf, protocol, next)
          write_value(xs[1], buf, protocol, next)
          write_value(xs[2], buf, protocol, next)
          buf.write_byte(@types.Tuple3.to_byte())
        }
        _ => {
          buf.write_byte(@types.Mark.to_byte())
          for x in xs {
            write_value(x, buf, protocol, next)
          }
          buf.write_byte(@types.Tuple.to_byte())
        }
      }
    @types.PDict(entries) => {
      buf.write_byte(@types.EmptyDict.to_byte())
      if entries.length() == 1 {
        let (k, val) = entries[0]
        write_value(k, buf, protocol, next)
        write_value(val, buf, protocol, next)
        buf.write_byte(@types.SetItem.to_byte())
      } else if entries.length() > 1 {
        buf.write_byte(@types.Mark.to_byte())
        for pair in entries {
          write_value(pair.0, buf, protocol, next)
          write_value(pair.1, buf, protocol, next)
        }
        buf.write_byte(@types.SetItems.to_byte())
      }
    }
    @types.PSet(xs) => {
      buf.write_byte(@types.EmptySet.to_byte())
      if !xs.is_empty() {
        buf.write_byte(@types.Mark.to_byte())
        for x in xs {
          write_value(x, buf, protocol, next)
        }
        buf.write_byte(@types.AddItems.to_byte())
      }
    }
    @types.PFrozenSet(xs) => {
      buf.write_byte(@types.Mark.to_byte())
      for x in xs {
        write_value(x, buf, protocol, next)
      }
      buf.write_byte(@types.FrozenSet.to_byte())
    }
    _ =>
      raise @types.EncodeUnsupported(
        detail="refusing to serialize non-data symbolic node: \{v.to_python_repr()}",
      )
  }
}

///|
fn write_int(n : @bigint.BigInt, buf : @buffer.Buffer) -> Unit {
  let zero = @bigint.BigInt::from_int(0)
  let max_u8 = @bigint.BigInt::from_int(255)
  let max_u16 = @bigint.BigInt::from_int(65535)
  let min_i32 = @bigint.BigInt::from_int(-2147483648)
  let max_i32 = @bigint.BigInt::from_int(2147483647)
  if n >= zero && n <= max_u8 {
    buf.write_byte(@types.BinInt1.to_byte())
    buf.write_byte(n.to_int().to_byte())
  } else if n >= zero && n <= max_u16 {
    buf.write_byte(@types.BinInt2.to_byte())
    buf.write_uint16_le(n.to_uint().to_uint16())
  } else if n >= min_i32 && n <= max_i32 {
    buf.write_byte(@types.BinInt.to_byte())
    buf.write_int_le(n.to_int())
  } else {
    let raw = encode_twos_complement_le(n)
    if raw.length() <= 255 {
      buf.write_byte(@types.Long1.to_byte())
      buf.write_byte(raw.length().to_byte())
      buf.write_bytesview(raw[:])
    } else {
      buf.write_byte(@types.Long4.to_byte())
      buf.write_int_le(raw.length())
      buf.write_bytesview(raw[:])
    }
  }
}

///|
fn write_unicode(s : String, buf : @buffer.Buffer) -> Unit {
  let encoded = @utf8.encode(s)
  let len = encoded.length()
  if len <= 255 {
    buf.write_byte(@types.ShortBinUnicode.to_byte())
    buf.write_byte(len.to_byte())
  } else {
    buf.write_byte(@types.BinUnicode.to_byte())
    buf.write_uint_le(len.reinterpret_as_uint())
  }
  buf.write_bytesview(encoded[:])
}

///|
fn write_bytes(bs : Bytes, buf : @buffer.Buffer) -> Unit {
  let len = bs.length()
  if len <= 255 {
    buf.write_byte(@types.ShortBinBytes.to_byte())
    buf.write_byte(len.to_byte())
  } else {
    buf.write_byte(@types.BinBytes.to_byte())
    buf.write_uint_le(len.reinterpret_as_uint())
  }
  buf.write_bytesview(bs[:])
}
