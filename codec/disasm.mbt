///|
/// Render a human-readable disassembly matching CPython `pickletools.dis()` conventions.
///
/// Format per line: `<offset padded to 4>: <opcode byte char or hex> <OPCODE_NAME> [arg]`
pub fn disassemble(stream : DecodedStream) -> String {
  let sb = StringBuilder()
  let mut mark_depth : Int32 = 0
  for inst in stream.instructions {
    let op = inst.opcode
    if op is @types.PopMark ||
      op is @types.List ||
      op is @types.Tuple ||
      op is @types.Dict ||
      op is @types.Appends ||
      op is @types.SetItems ||
      op is @types.AddItems ||
      op is @types.Inst ||
      op is @types.Obj {
      if mark_depth > 0 {
        mark_depth -= 1
      }
    }
    sb.write_string(pad_left_int(inst.offset, 4))
    sb.write_string(": ")
    sb.write_string(format_op_byte(op.to_byte()))
    sb.write_char(' ')
    for _ in 0..<mark_depth {
      sb.write_string("    ")
    }
    sb.write_string(op.name())
    match inst.arg {
      @types.NoArg => ()
      @types.IntArg(n) => sb.write_string(" \{n}")
      @types.UInt64Arg(n) => sb.write_string(" \{n}")
      @types.BigIntArg(n) => sb.write_string(" \{n.to_string()}")
      @types.FloatArg(f) => sb.write_string(" \{f}")
      @types.BoolArg(b) => sb.write_string(if b { " True" } else { " False" })
      @types.StrArg(s) => {
        sb.write_string(" '")
        write_disasm_str(s, sb)
        sb.write_char('\'')
      }
      @types.BytesArg(bs) => {
        sb.write_string(" b'")
        write_disasm_bytes(bs, sb)
        sb.write_char('\'')
      }
      @types.PairArg(m, n) => sb.write_string(" '\{m} \{n}'")
    }
    sb.write_char('\n')
    if op is @types.Mark {
      mark_depth += 1
    }
  }
  sb.write_string(
    "highest protocol among opcodes = \{stream.highest_protocol}\n",
  )
  sb.to_string()
}

///|
/// Return a summary histogram mapping opcode names to occurrence counts.
pub fn opcode_histogram(stream : DecodedStream) -> Map[String, Int32] {
  let counts : Map[String, Int32] = Map([])
  for inst in stream.instructions {
    let key = inst.opcode.name()
    let prev = counts.get(key).unwrap_or(0)
    counts[key] = prev + 1
  }
  counts
}

///|
fn pad_left_int(n : Int32, width : Int32) -> String {
  let s = n.to_string()
  if s.length() >= width {
    return s
  }
  let sb = StringBuilder()
  for _ in 0..<(width - s.length()) {
    sb.write_char(' ')
  }
  sb.write_string(s)
  sb.to_string()
}

///|
fn format_op_byte(b : Byte) -> String {
  let v = b.to_int()
  if v >= 0x20 && v <= 0x7e {
    let sb = StringBuilder()
    sb.write_char(Int32::unsafe_to_char(v))
    sb.to_string()
  } else {
    let hex = "0123456789abcdef"
    let hi = (v >> 4) & 0xf
    let lo = v & 0xf
    let sb = StringBuilder()
    sb.write_string("\\x")
    sb.write_char(hex.get_char(hi).unwrap_or('0'))
    sb.write_char(hex.get_char(lo).unwrap_or('0'))
    sb.to_string()
  }
}

///|
fn write_disasm_str(s : String, sb : StringBuilder) -> Unit {
  for c in s {
    match c {
      '\'' => sb.write_string("\\'")
      '\\' => sb.write_string("\\\\")
      '\n' => sb.write_string("\\n")
      '\r' => sb.write_string("\\r")
      '\t' => sb.write_string("\\t")
      _ => sb.write_char(c)
    }
  }
}

///|
fn write_disasm_bytes(bs : Bytes, sb : StringBuilder) -> Unit {
  let hex = "0123456789abcdef"
  for i in 0..<bs.length() {
    let b = bs[i].to_int()
    if b >= 0x20 && b <= 0x7e && b != 0x27 && b != 0x5c {
      sb.write_char(Int32::unsafe_to_char(b))
    } else {
      sb.write_string("\\x")
      sb.write_char(hex.get_char((b >> 4) & 0xf).unwrap_or('0'))
      sb.write_char(hex.get_char(b & 0xf).unwrap_or('0'))
    }
  }
}
