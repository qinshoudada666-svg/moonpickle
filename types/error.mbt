///|
/// Errors raised while decoding, disassembling, executing, encoding, or inspecting Pickle streams.
#derive(Debug, Eq)
pub(all) suberror PickleError {
  UnexpectedEof(offset~ : Int32, context~ : String)
  UnknownOpcode(offset~ : Int32, byte~ : Byte)
  InvalidProtocol(offset~ : Int32, version~ : Int32)
  InvalidArgument(offset~ : Int32, opcode~ : String, detail~ : String)
  InvalidUtf8(offset~ : Int32, detail~ : String)
  StackUnderflow(offset~ : Int32, opcode~ : String)
  MissingMark(offset~ : Int32, opcode~ : String)
  MissingMemo(offset~ : Int32, key~ : Int32)
  InvalidStackType(offset~ : Int32, opcode~ : String, detail~ : String)
  MissingStop(offset~ : Int32)
  LimitExceeded(offset~ : Int32, limit~ : String, value~ : Int32)
  EncodeUnsupported(detail~ : String)
  InvalidArchive(detail~ : String)
}

///|
pub impl Show for PickleError with fn output(self, logger) {
  match self {
    UnexpectedEof(offset~, context~) =>
      logger.write_string("UnexpectedEof at byte \{offset}: \{context}")
    UnknownOpcode(offset~, byte~) =>
      logger.write_string(
        "UnknownOpcode at byte \{offset}: 0x\{byte.to_int().to_string(radix=16)}",
      )
    InvalidProtocol(offset~, version~) =>
      logger.write_string(
        "InvalidProtocol at byte \{offset}: unsupported version \{version}",
      )
    InvalidArgument(offset~, opcode~, detail~) =>
      logger.write_string(
        "InvalidArgument at byte \{offset} (\{opcode}): \{detail}",
      )
    InvalidUtf8(offset~, detail~) =>
      logger.write_string("InvalidUtf8 at byte \{offset}: \{detail}")
    StackUnderflow(offset~, opcode~) =>
      logger.write_string("StackUnderflow at byte \{offset} (\{opcode})")
    MissingMark(offset~, opcode~) =>
      logger.write_string("MissingMark at byte \{offset} (\{opcode})")
    MissingMemo(offset~, key~) =>
      logger.write_string("MissingMemo at byte \{offset}: slot \{key}")
    InvalidStackType(offset~, opcode~, detail~) =>
      logger.write_string(
        "InvalidStackType at byte \{offset} (\{opcode}): \{detail}",
      )
    MissingStop(offset~) =>
      logger.write_string(
        "MissingStop at byte \{offset}: stream ended before STOP opcode",
      )
    LimitExceeded(offset~, limit~, value~) =>
      logger.write_string(
        "LimitExceeded at byte \{offset}: \{limit} exceeded (\{value})",
      )
    EncodeUnsupported(detail~) =>
      logger.write_string("EncodeUnsupported: \{detail}")
    InvalidArchive(detail~) => logger.write_string("InvalidArchive: \{detail}")
  }
}

///|
/// Bounded execution and decoding limits to defend against untrusted pickle bombs and DoS payloads.
#derive(Debug, Eq)
pub(all) struct DecodeLimits {
  max_ops : Int32
  max_stack_depth : Int32
  max_memo_entries : Int32
  max_bytes_len : Int32
  max_container_items : Int32
  max_nesting_depth : Int32
}

///|
/// Default safe limits suitable for inspecting typical ML checkpoints and application pickles.
pub fn DecodeLimits::default() -> DecodeLimits {
  {
    max_ops: 2_000_000,
    max_stack_depth: 65_536,
    max_memo_entries: 500_000,
    max_bytes_len: 64 * 1024 * 1024,
    max_container_items: 1_000_000,
    max_nesting_depth: 256,
  }
}

///|
/// Tighter limits intended for untrusted network uploads and browser/Wasm sandboxes.
pub fn DecodeLimits::strict() -> DecodeLimits {
  {
    max_ops: 200_000,
    max_stack_depth: 4_096,
    max_memo_entries: 50_000,
    max_bytes_len: 4 * 1024 * 1024,
    max_container_items: 100_000,
    max_nesting_depth: 64,
  }
}
