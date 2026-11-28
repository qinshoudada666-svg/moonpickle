///|
test "scanner policies, dynamic STACK_GLOBAL, EXT, BUILD __setstate__, and text report" {
  // Dynamic STACK_GLOBAL (non-literal module operand produced by REDUCE) -> MPK005
  let dyn_sg : Bytes = b"\x80\x04cbuiltins\nstr\n\x8c\x02os\x85R\x8c\x06system\x93\x8c\x02id\x85R."
  let r_dyn = @scanner.scan(dyn_sg[:], policy=@scanner.PyTorchSafe)
  inspect(r_dyn.verdict, content="MALICIOUS")
  assert_true(r_dyn.findings.iter().any(f => f.rule_id == "MPK005"))

  // Exfil / IO global (MPK003): socket.create_connection
  let exfil : Bytes = b"csocket\ncreate_connection\n\x8c\x071.2.3.4K\x50\x86\x85R."
  let r_ex = @scanner.scan(exfil[:], policy=@scanner.PyTorchSafe)
  inspect(r_ex.verdict, content="MALICIOUS")
  assert_true(r_ex.findings.iter().any(f => f.rule_id == "MPK003"))

  // BUILD overwriting __setstate__ (MPK008)
  let build_hijack : Bytes = b"ccollections\nOrderedDict\n)R}(\x8c\x0c__setstate__\x8c\x04evilub."
  let r_bh = @scanner.scan(build_hijack[:], policy=@scanner.PyTorchSafe)
  assert_true(r_bh.findings.iter().any(f => f.rule_id == "MPK008"))

  // EXT1 opaque registry abuse (MPK007)
  let ext_op : Bytes = b"\x80\x02\x82\x01\x8c\x01x\x85R."
  let r_ext = @scanner.scan(ext_op[:], policy=@scanner.PyTorchSafe)
  assert_true(r_ext.findings.iter().any(f => f.rule_id == "MPK007"))

  // Custom policy allow/deny
  let custom = @scanner.Custom(allow=[("myapp.models", "SafeConfig")], deny=[
    ("myapp.models", "AdminBackdoor"),
  ])
  let ok_custom : Bytes = b"cmyapp.models\nSafeConfig\n)R."
  inspect(@scanner.scan(ok_custom[:], policy=custom).verdict, content="SAFE")
  let bad_custom : Bytes = b"cmyapp.models\nAdminBackdoor\n)R."
  inspect(
    @scanner.scan(bad_custom[:], policy=custom).verdict,
    content="MALICIOUS",
  )

  // Verify human text report & JSON serialization
  let text = r_dyn.to_text()
  assert_true(text.contains("MoonPickle Security Audit Report"))
  assert_true(text.contains("MALICIOUS"))
  let js = r_dyn.to_json_value().stringify()
  assert_true(js.contains("\"verdict\":\"MALICIOUS\""))
}
