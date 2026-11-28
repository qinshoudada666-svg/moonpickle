///|
/// Severity levels aligned with SARIF 2.1.0 and CWE-502 supply-chain security audits.
#derive(Debug, Eq, Compare)
pub(all) enum Severity {
  Info
  Medium
  High
  Critical
}

///|
pub fn Severity::as_str(self : Severity) -> String {
  match self {
    Info => "INFO"
    Medium => "MEDIUM"
    High => "HIGH"
    Critical => "CRITICAL"
  }
}

///|
pub impl Show for Severity with fn output(self, logger) {
  logger.write_string(self.as_str())
}

///|
/// High-level security verdict for a scanned Pickle stream or PyTorch `.pt` archive.
#derive(Debug, Eq)
pub(all) enum Verdict {
  Safe
  Suspicious
  Malicious
}

///|
pub fn Verdict::as_str(self : Verdict) -> String {
  match self {
    Safe => "SAFE"
    Suspicious => "SUSPICIOUS"
    Malicious => "MALICIOUS"
  }
}

///|
pub impl Show for Verdict with fn output(self, logger) {
  logger.write_string(self.as_str())
}

///|
/// Individual audit finding with rule ID (`MPK001`..`MPK010`), exact byte offset, and remediation guidance.
#derive(Debug, Eq)
pub(all) struct Finding {
  rule_id : String
  severity : Severity
  offset : Int32
  opcode : String
  title : String
  detail : String
  expression : String
  source_entry : String
}

///|
/// Full security scan report for a raw `.pkl` stream or PyTorch `.pt` ZIP archive.
#derive(Debug, Eq)
pub(all) struct ScanReport {
  verdict : Verdict
  risk_score : Int32
  protocol : Int32
  is_archive : Bool
  streams_scanned : Int32
  instruction_count : Int32
  cycle_detected : Bool
  globals_found : Array[String]
  findings : Array[Finding]
  tensors : Array[@vm.TensorDescriptor]
}

///|
/// Scan either a raw Pickle stream (`.pkl`) OR a PyTorch ZIP archive (`.pt`/`.pth`)
/// under the selected `Policy`, returning a comprehensive `ScanReport`.
pub fn scan(
  data : BytesView,
  policy~ : Policy = PyTorchSafe,
  limits~ : @types.DecodeLimits = @types.DecodeLimits::default(),
) -> ScanReport raise @types.PickleError {
  if @archive.is_zip(data) {
    scan_zip_archive(data, policy~, limits~)
  } else {
    scan_pickle_bytes(data, policy~, limits~, source_entry="<stream>")
  }
}

///|
/// Scan raw Pickle bytecode bytes (including concatenated multi-stream polyglot checks).
pub fn scan_pickle_bytes(
  data : BytesView,
  policy~ : Policy = PyTorchSafe,
  limits~ : @types.DecodeLimits = @types.DecodeLimits::default(),
  source_entry~ : String = "<stream>",
) -> ScanReport raise @types.PickleError {
  let findings : Array[Finding] = []
  let globals_found : Array[String] = []
  let seen_globals : Map[String, Bool] = Map([])
  let tensors : Array[@vm.TensorDescriptor] = []
  let mut max_proto : Int32 = 0
  let mut total_insts : Int32 = 0
  let mut streams_scanned : Int32 = 0
  let mut any_cycle = false
  let mut raw_score : Int32 = 0

  let mut offset : Int32 = 0
  let len = data.length()
  while offset < len {
    if streams_scanned > 0 {
      findings.push({
        rule_id: "MPK009",
        severity: High,
        offset,
        opcode: "STOP",
        title: "Concatenated multi-stream Pickle payload detected",
        detail: "Additional Pickle stream starts at byte \{offset} after an earlier STOP opcode; multi-stream payloads are commonly used to hide secondary exploits.",
        expression: "<stream #\{streams_scanned + 1}>",
        source_entry,
      })
      raw_score += 45
    }
    let stream = @codec.decode_stream(data, limits~, start_offset=offset) catch {
      err =>
        if streams_scanned > 0 {
          findings.push({
            rule_id: "MPK009",
            severity: Medium,
            offset,
            opcode: "STOP",
            title: "Trailing non-Pickle bytes after STOP",
            detail: "\{len - offset} trailing bytes follow STOP opcode (\{err})",
            expression: "<trailing \{len - offset}B>",
            source_entry,
          })
          raw_score += 35
          break
        } else {
          raise err
        }
    }
    let exec = @vm.execute_stream(stream, limits~)
    streams_scanned += 1
    total_insts += stream.instructions.length()
    if stream.effective_protocol() > max_proto {
      max_proto = stream.effective_protocol()
    }
    if exec.cycle_detected {
      any_cycle = true
    }
    let found_tensors = @vm.extract_pytorch_tensors(exec.value)
    for t in found_tensors {
      tensors.push(t)
    }

    // Analyze every recorded VM execution event
    for ev in exec.events {
      let expr_str = ev.expr.to_python_repr(max_depth=8)
      if ev.discarded {
        findings.push({
          rule_id: "MPK004",
          severity: Critical,
          offset: ev.offset,
          opcode: ev.opcode.name(),
          title: "Hidden side-effect call discarded via POP/POP_MARK",
          detail: "A callable result was computed and immediately popped off the stack so the final return value appears benign (classic CWE-502 stealth payload).",
          expression: expr_str,
          source_entry,
        })
        raw_score += 85
      }
      match ev.kind {
        @vm.GlobalImport(module_name~, qualname~) => {
          let full = "\{module_name}.\{qualname}"
          if !seen_globals.contains(full) {
            seen_globals[full] = true
            globals_found.push(full)
          }
          let threat = classify_global(module_name, qualname, policy)
          raw_score += emit_global_finding(
            threat,
            ev.offset,
            ev.opcode.name(),
            full,
            expr_str,
            source_entry,
            findings,
          )
        }
        @vm.CallInst(module_name~, class_name~) => {
          let full = "\{module_name}.\{class_name}"
          if !seen_globals.contains(full) {
            seen_globals[full] = true
            globals_found.push(full)
          }
          let threat = classify_global(module_name, class_name, policy)
          raw_score += emit_global_finding(
            threat,
            ev.offset,
            "INST",
            full,
            expr_str,
            source_entry,
            findings,
          )
        }
        @vm.DynamicStackGlobal => {
          findings.push({
            rule_id: "MPK005",
            severity: Critical,
            offset: ev.offset,
            opcode: "STACK_GLOBAL",
            title: "Dynamic/obfuscated STACK_GLOBAL import",
            detail: "STACK_GLOBAL received non-literal module or symbol operands constructed at runtime, a high-confidence evasion technique.",
            expression: expr_str,
            source_entry,
          })
          raw_score += 85
        }
        @vm.ExtRegistry(code~) => {
          findings.push({
            rule_id: "MPK007",
            severity: High,
            offset: ev.offset,
            opcode: ev.opcode.name(),
            title: "Opaque copyreg extension registry reference",
            detail: "Extension code \{code} resolves an external registered callable without naming it in the stream.",
            expression: expr_str,
            source_entry,
          })
          raw_score += 50
        }
        @vm.ApplyBuild =>
          if is_suspicious_build(ev.expr, policy) {
            findings.push({
              rule_id: "MPK008",
              severity: High,
              offset: ev.offset,
              opcode: "BUILD",
              title: "Suspicious BUILD state overwrite or __setstate__ gadget",
              detail: "BUILD mutates an object's attributes/state with sensitive dunder keys or an unallowed target type.",
              expression: expr_str,
              source_entry,
            })
            raw_score += 55
          }
        @vm.PersistentLoad =>
          if !is_allowed_persid(ev.expr, policy) {
            findings.push({
              rule_id: "MPK010",
              severity: Medium,
              offset: ev.offset,
              opcode: ev.opcode.name(),
              title: "Unrecognized persistent ID hook (PERSID/BINPERSID)",
              detail: "Stream invokes custom persistent_load() callback outside recognized PyTorch tensor storage format.",
              expression: expr_str,
              source_entry,
            })
            raw_score += 30
          }
        @vm.CallReduce | @vm.CallNewObj | @vm.CallNewObjEx | @vm.CallObj =>
          // Flag nested gadget chains where callable itself is another REDUCE/BUILD (e.g. getattr(builtins,'eval')('...'))
          if has_dynamic_callable(ev.expr) {
            findings.push({
              rule_id: "MPK002",
              severity: Critical,
              offset: ev.offset,
              opcode: ev.opcode.name(),
              title: "Dynamic callable chain invoked via \{ev.opcode.name()}",
              detail: "The callee is itself produced by another call/gadget (e.g., getattr/attrgetter/partial), enabling indirect arbitrary code execution.",
              expression: expr_str,
              source_entry,
            })
            raw_score += 85
          }
        @vm.OutOfBandBuffer(..) => ()
      }
    }

    offset += stream.bytes_consumed
  }

  let risk_score = if raw_score > 100 { 100 } else { raw_score }
  let verdict = compute_verdict(findings, risk_score)
  {
    verdict,
    risk_score,
    protocol: max_proto,
    is_archive: false,
    streams_scanned,
    instruction_count: total_insts,
    cycle_detected: any_cycle,
    globals_found,
    findings,
    tensors,
  }
}

///|
fn scan_zip_archive(
  data : BytesView,
  policy~ : Policy,
  limits~ : @types.DecodeLimits,
) -> ScanReport raise @types.PickleError {
  let zip = @archive.parse_zip(data)
  let findings : Array[Finding] = []
  let globals_found : Array[String] = []
  let seen_globals : Map[String, Bool] = Map([])
  let tensors : Array[@vm.TensorDescriptor] = []
  let mut max_proto : Int32 = 0
  let mut total_insts : Int32 = 0
  let mut streams_scanned : Int32 = 0
  let mut any_cycle = false
  let mut raw_score : Int32 = 0

  for anomaly in zip.anomalies {
    findings.push({
      rule_id: "MPK010",
      severity: High,
      offset: 0,
      opcode: "ZIP",
      title: "ZIP archive structural anomaly",
      detail: anomaly,
      expression: "<zip>",
      source_entry: "<archive>",
    })
    raw_score += 45
  }

  let pkl_entries = zip.pickle_entries()
  for entry in pkl_entries {
    if entry.compression_method != 0 {
      findings.push({
        rule_id: "MPK010",
        severity: Medium,
        offset: entry.local_header_offset,
        opcode: "ZIP",
        title: "Compressed Pickle entry in archive",
        detail: "Entry '\{entry.name}' uses compression method \{entry.compression_method}; decompress before scanning.",
        expression: entry.name,
        source_entry: entry.name,
      })
      raw_score += 25
      continue
    }
    let payload = entry.read_stored(data)
    let sub = scan_pickle_bytes(
      payload,
      policy~,
      limits~,
      source_entry=entry.name,
    )
    if sub.protocol > max_proto {
      max_proto = sub.protocol
    }
    total_insts += sub.instruction_count
    streams_scanned += sub.streams_scanned
    if sub.cycle_detected {
      any_cycle = true
    }
    raw_score += sub.risk_score
    for g in sub.globals_found {
      if !seen_globals.contains(g) {
        seen_globals[g] = true
        globals_found.push(g)
      }
    }
    for f in sub.findings {
      findings.push(f)
    }
    for t in sub.tensors {
      tensors.push(t)
    }
  }

  let risk_score = if raw_score > 100 { 100 } else { raw_score }
  let verdict = compute_verdict(findings, risk_score)
  {
    verdict,
    risk_score,
    protocol: max_proto,
    is_archive: true,
    streams_scanned,
    instruction_count: total_insts,
    cycle_detected: any_cycle,
    globals_found,
    findings,
    tensors,
  }
}

///|
fn emit_global_finding(
  threat : GlobalThreat,
  offset : Int32,
  opcode : String,
  full_name : String,
  expr : String,
  source_entry : String,
  findings : Array[Finding],
) -> Int32 {
  match threat {
    AllowedByPolicy => 0
    CriticalExec => {
      findings.push({
        rule_id: "MPK001",
        severity: Critical,
        offset,
        opcode,
        title: "Arbitrary code/command execution global: \{full_name}",
        detail: "Importing '\{full_name}' enables immediate remote code execution during pickle.loads() (CWE-502).",
        expression: expr,
        source_entry,
      })
      90
    }
    ReflectionGadget => {
      findings.push({
        rule_id: "MPK002",
        severity: High,
        offset,
        opcode,
        title: "Reflection / indirection gadget import: \{full_name}",
        detail: "Importing '\{full_name}' allows resolving arbitrary attributes/callables to bypass static global blocklists.",
        expression: expr,
        source_entry,
      })
      70
    }
    ExfilOrIo => {
      findings.push({
        rule_id: "MPK003",
        severity: High,
        offset,
        opcode,
        title: "Network or filesystem access global: \{full_name}",
        detail: "Importing '\{full_name}' enables data exfiltration or local file tampering during deserialization.",
        expression: expr,
        source_entry,
      })
      65
    }
    UnlistedGlobal => {
      findings.push({
        rule_id: "MPK006",
        severity: High,
        offset,
        opcode,
        title: "Unallowed global import outside active policy: \{full_name}",
        detail: "Global '\{full_name}' is not permitted under the selected deserialization policy.",
        expression: expr,
        source_entry,
      })
      55
    }
  }
}

///|
fn has_dynamic_callable(v : @types.Value) -> Bool {
  match v {
    @types.PReduce(callable~, ..)
    | @types.PNewObj(cls=callable, ..)
    | @types.PNewObjEx(cls=callable, ..)
    | @types.PObj(cls=callable, ..) =>
      match callable {
        @types.PGlobal(..) => false
        _ => true
      }
    _ => false
  }
}

///|
fn is_suspicious_build(v : @types.Value, policy : Policy) -> Bool {
  match v {
    @types.PBuild(target~, state~) => {
      if contains_dunder_key(state) {
        return true
      }
      match policy {
        StrictData => true
        _ =>
          // Allow standard OrderedDict/numpy/torch state builds if target is safe
          match target {
            @types.PReduce(callable=@types.PGlobal(module_name~, qualname~), ..) =>
              classify_global(module_name, qualname, policy) != AllowedByPolicy
            @types.PNewObj(cls=@types.PGlobal(module_name~, qualname~), ..) =>
              classify_global(module_name, qualname, policy) != AllowedByPolicy
            _ => true
          }
      }
    }
    _ => false
  }
}

///|
fn contains_dunder_key(v : @types.Value) -> Bool {
  match v {
    @types.PDict(entries) => {
      for pair in entries {
        match pair.0 {
          @types.PStr(k) =>
            if k == "__setstate__" ||
              k == "__reduce__" ||
              k == "__reduce_ex__" ||
              k == "__class__" ||
              k == "__globals__" ||
              k == "__builtins__" ||
              k == "__dict__" {
              return true
            }
          _ => ()
        }
      }
      false
    }
    @types.PTuple(xs) => {
      for x in xs {
        if contains_dunder_key(x) {
          return true
        }
      }
      false
    }
    _ => false
  }
}

///|
fn is_allowed_persid(v : @types.Value, policy : Policy) -> Bool {
  match policy {
    PyTorchSafe =>
      match v {
        @types.PPersId(@types.PTuple([@types.PStr("storage"), ..])) => true
        _ => false
      }
    _ => false
  }
}

///|
fn compute_verdict(findings : Array[Finding], risk_score : Int32) -> Verdict {
  for f in findings {
    if f.severity is Critical {
      return Malicious
    }
  }
  if risk_score >= 60 {
    Malicious
  } else if !findings.is_empty() {
    Suspicious
  } else {
    Safe
  }
}
