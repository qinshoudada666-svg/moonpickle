///|
fn parse_hex_bytes(hex : String) -> Bytes? {
  let nibbles : Array[Int32] = []
  for i in 0..<hex.length() {
    let ch = hex[i]
    if ch == ' ' || ch == '\n' || ch == '\r' || ch == '\t' {
      continue
    }
    let v = if ch >= '0' && ch <= '9' {
      ch.to_int() - 48
    } else if ch >= 'a' && ch <= 'f' {
      ch.to_int() - 97 + 10
    } else if ch >= 'A' && ch <= 'F' {
      ch.to_int() - 65 + 10
    } else {
      return None
    }
    nibbles.push(v)
  }
  if nibbles.length() % 2 != 0 {
    return None
  }
  let out : Array[Byte] = []
  let mut i = 0
  while i < nibbles.length() {
    out.push(((nibbles[i] << 4) | nibbles[i + 1]).to_byte())
    i += 2
  }
  Some(Bytes::from_array(out))
}

///|
/// Scan hex-encoded `.pkl` or `.pt` bytes under policy (`"strict"`, `"pytorch"`, `"numpy"`)
/// and return a JSON security audit report (safe for browser / Node.js / Edge Wasm sandboxes).
#export_name("moonpickle_scan_hex")
pub fn moonpickle_scan_hex(hex_input : String, policy_name : String) -> String {
  let bytes = match parse_hex_bytes(hex_input) {
    Some(bs) => bs
    None => return "{\"error\":\"invalid hex input\"}"
  }
  let policy : @mp.Policy = match policy_name {
    "strict" => @mp.Policy::StrictData
    "numpy" => @mp.Policy::NumPySafe
    _ => @mp.Policy::PyTorchSafe
  }
  let report = @mp.scan(bytes[:], policy~, limits=@mp.DecodeLimits::strict()) catch {
    err =>
      return Json::object({ "error": Json::string(Show::to_string(err)) }).stringify()
  }
  report.to_json_value().stringify()
}

///|
/// Disassemble hex-encoded Pickle bytecode into CPython `pickletools.dis()` format.
#export_name("moonpickle_disassemble_hex")
pub fn moonpickle_disassemble_hex(hex_input : String) -> String {
  let bytes = match parse_hex_bytes(hex_input) {
    Some(bs) => bs
    None => return "ERROR: invalid hex input"
  }
  @mp.disassemble(bytes[:], limits=@mp.DecodeLimits::strict()) catch {
    err => "ERROR: \{err}"
  }
}
