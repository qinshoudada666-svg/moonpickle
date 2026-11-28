///|
test "end-to-end encode -> decode -> execute -> scan pipeline" {
  let payload = @moonpickle.Value::PDict([
    (@moonpickle.Value::PStr("model"), @moonpickle.Value::PStr("moonbit-demo")),
    (@moonpickle.Value::PStr("layers"), @moonpickle.Value::int(12)),
    (@moonpickle.Value::PStr("lr"), @moonpickle.Value::PFloat(0.0003)),
    (
      @moonpickle.Value::PStr("tags"),
      @moonpickle.Value::PList([
        @moonpickle.Value::PStr("safe"),
        @moonpickle.Value::PStr("v4"),
      ]),
    ),
  ])
  let bytes = @moonpickle.encode(payload)
  let report = @moonpickle.scan(bytes[:], policy=@moonpickle.Policy::StrictData)
  inspect(report.verdict, content="SAFE")
  inspect(report.risk_score, content="0")
  let exec = @moonpickle.execute(bytes[:])
  assert_eq(exec.value, payload)
}
