///|
test "execute protocol 4 dictionary with shared memo reference" {
  // {'k': 42, 'ok': True}
  let raw : Bytes = b"\x80\x04\x95\x11\x00\x00\x00\x00\x00\x00\x00\x7d\x94\x28\x8c\x01k\x94K*\x8c\x02ok\x94\x88u."
  let res = @vm.execute_bytes(raw)
  inspect(res.value.to_python_repr(), content="{\"k\": 42, \"ok\": True}")
  assert_true(res.value.is_pure_data())
  assert_false(res.cycle_detected)
  inspect(res.discarded_call_count, content="0")
}

///|
test "execute self-referential cyclic list safely without infinite recursion" {
  // Protocol 4 cyclic list: a = []; a.append(a)
  // PROTO 4, EMPTY_LIST, MEMOIZE (0), BINGET 0, APPEND, STOP
  let raw : Bytes = b"\x80\x04]\x94h\x00a."
  let res = @vm.execute_bytes(raw)
  assert_true(res.cycle_detected)
  inspect(res.value.to_python_repr(), content="[<memo#0>]")
}

///|
test "detect hidden POPped REDUCE side-effect payload while returning innocent data" {
  // GLOBAL os\nsystem\n SHORT_BINUNICODE 'whoami' TUPLE1 REDUCE POP EMPTY_DICT STOP
  let raw : Bytes = b"cos\nsystem\n\x8c\x06whoami\x85R0}."
  let res = @vm.execute_bytes(raw)
  // Final value looks completely harmless!
  inspect(res.value.to_python_repr(), content="{}")
  assert_true(res.value.is_pure_data())
  // Yet VM execution trace caught the hidden discarded RCE call!
  inspect(res.discarded_call_count, content="1")
  inspect(res.events.length(), content="2")
  assert_true(res.events[1].discarded)
  inspect(res.events[1].expr.to_python_repr(), content="os.system(\"whoami\")")
}

///|
test "extract PyTorch tensor descriptor safely from symbolic state_dict" {
  let tensor_node = @types.PReduce(
    callable=@types.PGlobal(
      module_name="torch._utils",
      qualname="_rebuild_tensor_v2",
    ),
    args=@types.PTuple([
      @types.PPersId(
        @types.PTuple([
          @types.PStr("storage"),
          @types.PGlobal(module_name="torch", qualname="FloatStorage"),
          @types.PStr("0"),
          @types.PStr("cpu"),
          @types.Value::int(2048),
        ]),
      ),
      @types.Value::int(0),
      @types.PTuple([@types.Value::int(32), @types.Value::int(64)]),
      @types.PTuple([@types.Value::int(64), @types.Value::int(1)]),
      @types.PBool(true),
    ]),
  )
  let state_dict = @types.PDict([(@types.PStr("linear.weight"), tensor_node)])
  let tensors = @vm.extract_pytorch_tensors(state_dict)
  inspect(tensors.length(), content="1")
  inspect(tensors[0].name, content="linear.weight")
  inspect(tensors[0].storage_type, content="torch.FloatStorage")
  inspect(tensors[0].storage_numel, content="2048")
  debug_inspect(tensors[0].shape, content="[32, 64]")
  assert_true(tensors[0].requires_grad)
}
