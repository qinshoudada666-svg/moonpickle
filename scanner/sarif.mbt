///|
/// Render a human-readable CLI security audit report.
pub fn ScanReport::to_text(self : ScanReport) -> String {
  let sb = StringBuilder()
  sb.write_string("=== MoonPickle Security Audit Report ===\n")
  sb.write_string("Verdict       : \{self.verdict}\n")
  sb.write_string("Risk Score    : \{self.risk_score}/100\n")
  sb.write_string("Protocol      : v\{self.protocol}\n")
  let container = if self.is_archive {
    "ZIP/PyTorch Archive"
  } else {
    "Raw Pickle Stream"
  }
  sb.write_string("Container     : \{container}\n")
  sb.write_string("Streams       : \{self.streams_scanned}\n")
  sb.write_string("Instructions  : \{self.instruction_count}\n")
  sb.write_string("Cycles        : \{self.cycle_detected}\n")
  sb.write_string("Globals Found : \{self.globals_found.length()}\n")
  if !self.globals_found.is_empty() {
    for g in self.globals_found {
      sb.write_string("  - \{g}\n")
    }
  }
  if !self.tensors.is_empty() {
    sb.write_string("PyTorch Tensors (\{self.tensors.length()}):\n")
    for t in self.tensors {
      sb.write_string(
        "  - \{t.name}: \{t.storage_type} shape=\{Repr(t.shape)} device=\{t.device} numel=\{t.storage_numel}\n",
      )
    }
  }
  sb.write_string("Findings (\{self.findings.length()}):\n")
  if self.findings.is_empty() {
    sb.write_string("  No security issues detected under active policy.\n")
  } else {
    for f in self.findings {
      sb.write_string(
        "  [\{f.severity}] \{f.rule_id} @\{f.source_entry}:\{f.offset} (\{f.opcode}) - \{f.title}\n",
      )
      sb.write_string("    Detail: \{f.detail}\n")
      sb.write_string("    Expr  : \{f.expression}\n")
    }
  }
  sb.to_string()
}

///|
/// Serialize a `ScanReport` into a structured `Json` document.
pub fn ScanReport::to_json_value(self : ScanReport) -> Json {
  let findings_json : Array[Json] = []
  for f in self.findings {
    findings_json.push(
      Json::object({
        "rule_id": Json::string(f.rule_id),
        "severity": Json::string(f.severity.as_str()),
        "offset": Json::number(f.offset.to_double()),
        "opcode": Json::string(f.opcode),
        "title": Json::string(f.title),
        "detail": Json::string(f.detail),
        "expression": Json::string(f.expression),
        "source_entry": Json::string(f.source_entry),
      }),
    )
  }
  let tensors_json : Array[Json] = []
  for t in self.tensors {
    tensors_json.push(@json.ToJson::to_json(t))
  }
  Json::object({
    "verdict": Json::string(self.verdict.as_str()),
    "risk_score": Json::number(self.risk_score.to_double()),
    "protocol": Json::number(self.protocol.to_double()),
    "is_archive": Json::boolean(self.is_archive),
    "streams_scanned": Json::number(self.streams_scanned.to_double()),
    "instruction_count": Json::number(self.instruction_count.to_double()),
    "cycle_detected": Json::boolean(self.cycle_detected),
    "globals_found": Json::array(self.globals_found.map(g => Json::string(g))),
    "findings": Json::array(findings_json),
    "tensors": Json::array(tensors_json),
  })
}

///|
/// Export findings as a SARIF 2.1.0 JSON report compatible with GitHub Code Scanning & CI pipelines.
pub fn ScanReport::to_sarif_json(
  self : ScanReport,
  artifact_uri~ : String = "model.pkl",
) -> Json {
  let results : Array[Json] = []
  for f in self.findings {
    let level = match f.severity {
      Critical | High => "error"
      Medium => "warning"
      Info => "note"
    }
    results.push(
      Json::object({
        "ruleId": Json::string(f.rule_id),
        "level": Json::string(level),
        "message": Json::object({
          "text": Json::string(
            "\{f.title} — \{f.detail} (expr: \{f.expression})",
          ),
        }),
        "locations": Json::array([
          Json::object({
            "physicalLocation": Json::object({
              "artifactLocation": Json::object({
                "uri": Json::string(
                  if f.source_entry == "<stream>" {
                    artifact_uri
                  } else {
                    "\{artifact_uri}!/\{f.source_entry}"
                  },
                ),
              }),
              "region": Json::object({
                "byteOffset": Json::number(f.offset.to_double()),
                "byteLength": Json::number(1.0),
              }),
            }),
          }),
        ]),
      }),
    )
  }
  Json::object({
    "$schema": Json::string("https://json.schemastore.org/sarif-2.1.0.json"),
    "version": Json::string("2.1.0"),
    "runs": Json::array([
      Json::object({
        "tool": Json::object({
          "driver": Json::object({
            "name": Json::string("MoonPickle"),
            "version": Json::string("0.1.0"),
            "informationUri": Json::string("https://mooncakes.io"),
            "rules": Json::array(sarif_rules()),
          }),
        }),
        "results": Json::array(results),
      }),
    ]),
  })
}

///|
fn sarif_rules() -> Array[Json] {
  let defs : Array[(String, String, String)] = [
    ("MPK001", "CWE-502 Direct Code/Command Execution Global", "error"),
    ("MPK002", "CWE-502 Reflection or Dynamic Callable Gadget Chain", "error"),
    ("MPK003", "CWE-502 Network or Filesystem Access Global", "error"),
    ("MPK004", "CWE-502 Hidden Side-Effect Payload Discarded via POP", "error"),
    ("MPK005", "CWE-502 Dynamic/Obfuscated STACK_GLOBAL", "error"),
    ("MPK006", "CWE-502 Unallowed Global Import Outside Policy", "error"),
    ("MPK007", "CWE-502 Extension Registry Opcode Abuse (EXT1/2/4)", "error"),
    ("MPK008", "CWE-502 Suspicious BUILD / __setstate__ Overwrite", "error"),
    ("MPK009", "CWE-502 Multi-Stream / Trailing Polyglot Pickle", "warning"),
    ("MPK010", "CWE-502 Persistent ID or Archive Anomaly", "warning"),
  ]
  let out : Array[Json] = []
  for item in defs {
    let (id, name, level) = item
    out.push(
      Json::object({
        "id": Json::string(id),
        "shortDescription": Json::object({ "text": Json::string(name) }),
        "defaultConfiguration": Json::object({ "level": Json::string(level) }),
        "properties": Json::object({
          "tags": Json::array([
            Json::string("security"),
            Json::string("CWE-502"),
            Json::string("ml-supply-chain"),
          ]),
        }),
      }),
    )
  }
  out
}
