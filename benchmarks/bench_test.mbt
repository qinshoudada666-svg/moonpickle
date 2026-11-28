///|
fn make_benchmark_payload() -> Bytes {
  let rows : Array[@mp.Value] = []
  for i in 0..<200 {
    rows.push(
      @mp.Value::PDict([
        (@mp.Value::PStr("id"), @mp.Value::int(i)),
        (
          @mp.Value::PStr("layer"),
          @mp.Value::PStr("transformer.h.\{i}.mlp.c_fc.weight"),
        ),
        (@mp.Value::PStr("scale"), @mp.Value::PFloat(0.015625 * i.to_double())),
        (@mp.Value::PStr("active"), @mp.Value::PBool(i % 2 == 0)),
      ]),
    )
  }
  let root = @mp.Value::PDict([
    (@mp.Value::PStr("format"), @mp.Value::PStr("moonpickle-bench")),
    (@mp.Value::PStr("entries"), @mp.Value::PList(rows)),
  ])
  try! @mp.encode(root)
}

///|
test "bench: decode 200-entry Protocol 4 pickle" (b : @bench.T) {
  let data = make_benchmark_payload()
  b.bench(() => b.keep(try! @mp.decode(data[:])))
}

///|
test "bench: execute symbolic VM on 200-entry pickle" (b : @bench.T) {
  let data = make_benchmark_payload()
  b.bench(() => b.keep(try! @mp.execute(data[:])))
}

///|
test "bench: full CWE-502 security scan on 200-entry pickle" (b : @bench.T) {
  let data = make_benchmark_payload()
  b.bench(() => b.keep(try! @mp.scan(data[:], policy=@mp.Policy::StrictData)))
}

///|
test "bench: Protocol 4 encode 200-entry structure" (b : @bench.T) {
  let data = make_benchmark_payload()
  let val = (try! @mp.execute(data[:])).value
  b.bench(() => b.keep(try! @mp.encode(val)))
}
