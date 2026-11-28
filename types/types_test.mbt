///|
test "all 68 opcodes roundtrip byte mapping cleanly" {
  let ops = @types.all_opcodes()
  inspect(ops.length(), content="68")
  let seen : Map[Byte, @types.Opcode] = Map([])
  for op in ops {
    let b = op.to_byte()
    assert_false(seen.contains(b))
    seen[b] = op
    assert_eq(@types.Opcode::from_byte(b), Some(op))
    assert_true(op.min_protocol() >= 0 && op.min_protocol() <= 5)
    assert_true(op.name().length() > 0)
  }
}

///|
test "value pure data classification and repr" {
  let pure = @types.PDict([
    (
      @types.PStr("weights"),
      @types.PList([@types.Value::int(1), @types.PFloat(2.5)]),
    ),
    (@types.PStr("flag"), @types.PBool(true)),
  ])
  assert_true(pure.is_pure_data())
  inspect(
    pure.to_python_repr(),
    content="{\"weights\": [1, 2.5], \"flag\": True}",
  )

  let call = @types.PReduce(
    callable=@types.PGlobal(module_name="os", qualname="system"),
    args=@types.PTuple([@types.PStr("id")]),
  )
  assert_false(call.is_pure_data())
  inspect(call.to_python_repr(), content="os.system(\"id\")")
}
