///|
test "wasm_api scans safe, malicious, and invalid hex inputs cleanly" {
  let safe_json = @wasm_api.moonpickle_scan_hex(
    "80049511000000000000007d94288c016b944b2a8c026f6b9488752e", "strict",
  )
  assert_true(safe_json.contains("\"verdict\":\"SAFE\""))

  let mal_json = @wasm_api.moonpickle_scan_hex(
    "636f730a73797374656d0a8c0269648552307d2e", "pytorch",
  )
  assert_true(mal_json.contains("\"verdict\":\"MALICIOUS\""))
  assert_true(mal_json.contains("\"MPK004\""))

  let bad_hex = @wasm_api.moonpickle_scan_hex("zzzz", "pytorch")
  assert_true(bad_hex.contains("\"error\""))

  let dis = @wasm_api.moonpickle_disassemble_hex("80044b2a2e")
  assert_true(dis.contains("BININT1 42"))
}
