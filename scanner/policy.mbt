///|
/// Security policy governing which Python global imports are permitted during deserialization audits.
#derive(Debug, Eq)
pub(all) enum Policy {
  /// Only pure passive data (no globals, callables, extensions, or persistent IDs).
  StrictData
  /// Permits standard safe PyTorch & NumPy tensor reconstruction globals only.
  PyTorchSafe
  /// Permits standard safe NumPy array/dtype reconstruction globals only.
  NumPySafe
  /// Custom explicit allowlist and denylist of `(module, qualname)` pairs (`"*"` matches any qualname).
  Custom(allow~ : Array[(String, String)], deny~ : Array[(String, String)])
}

///|
/// Risk classification of a specific global import under our CWE-502 threat taxonomy.
#derive(Debug, Eq)
pub(all) enum GlobalThreat {
  CriticalExec
  ReflectionGadget
  ExfilOrIo
  AllowedByPolicy
  UnlistedGlobal
}

///|
/// Classify a `(module_name, qualname)` import against known attack vectors and the active `Policy`.
pub fn classify_global(
  module_name : String,
  qualname : String,
  policy : Policy,
) -> GlobalThreat {
  // Check custom explicit deny first
  match policy {
    Custom(deny~, ..) =>
      if pair_in_list(module_name, qualname, deny) {
        return CriticalExec
      }
    _ => ()
  }
  if is_critical_exec(module_name, qualname) {
    return CriticalExec
  }
  if is_reflection_gadget(module_name, qualname) {
    return ReflectionGadget
  }
  if is_exfil_or_io(module_name, qualname) {
    return ExfilOrIo
  }
  if is_allowed_by_policy(module_name, qualname, policy) {
    return AllowedByPolicy
  }
  UnlistedGlobal
}

///|
fn is_critical_exec(m : String, q : String) -> Bool {
  // Direct OS / shell / subprocess execution
  if m == "os" ||
    m == "posix" ||
    m == "nt" ||
    m == "subprocess" ||
    m == "commands" ||
    m == "pty" {
    if m == "subprocess" || m == "commands" || m == "pty" {
      return true
    }
    if q == "system" ||
      q == "popen" ||
      q.has_prefix("exec") ||
      q.has_prefix("spawn") ||
      q == "fork" ||
      q == "kill" {
      return true
    }
  }
  // Python dynamic code execution / dynamic import / bytecode compilation
  if m == "builtins" || m == "__builtin__" {
    if q == "eval" ||
      q == "exec" ||
      q == "compile" ||
      q == "__import__" ||
      q == "breakpoint" ||
      q == "input" {
      return true
    }
  }
  if m == "importlib" ||
    m.has_prefix("importlib.") ||
    m == "runpy" ||
    m == "marshal" ||
    m == "ctypes" ||
    m.has_prefix("ctypes.") ||
    m == "cffi" ||
    m == "pdb" ||
    m == "code" ||
    m == "codeop" ||
    m == "pip" ||
    m.has_prefix("pip.") ||
    m == "dill" ||
    m.has_prefix("dill.") ||
    m == "cloudpickle" ||
    m.has_prefix("cloudpickle.") ||
    m == "asyncio" ||
    m.has_prefix("asyncio.") ||
    m == "multiprocessing" ||
    m.has_prefix("multiprocessing.") {
    return true
  }
  if m == "types" &&
    (q == "CodeType" || q == "FunctionType" || q == "ModuleType") {
    return true
  }
  if (m == "torch.hub" || m == "torch.serialization") &&
    (q == "load" || q == "load_state_dict_from_url") {
    return true
  }
  if (m == "yaml" || m == "pickle" || m == "_pickle") &&
    (q == "load" || q == "unsafe_load" || q == "loads") {
    return true
  }
  if m == "numpy.testing._private.utils" || m == "distutils.spawn" {
    return true
  }
  false
}

///|
fn is_reflection_gadget(m : String, q : String) -> Bool {
  if m == "builtins" || m == "__builtin__" {
    if q == "getattr" ||
      q == "setattr" ||
      q == "delattr" ||
      q == "globals" ||
      q == "locals" ||
      q == "vars" ||
      q == "type" ||
      q == "object" {
      return true
    }
  }
  if m == "operator" &&
    (q == "attrgetter" || q == "methodcaller" || q == "itemgetter") {
    return true
  }
  if m == "functools" && (q == "partial" || q == "reduce") {
    return true
  }
  if m == "sys" && (q == "modules" || q == "exit" || q == "settrace") {
    return true
  }
  if m == "inspect" || m == "gc" {
    return true
  }
  false
}

///|
fn is_exfil_or_io(m : String, q : String) -> Bool {
  if m == "socket" ||
    m == "ssl" ||
    m == "http" ||
    m.has_prefix("http.") ||
    m == "urllib" ||
    m.has_prefix("urllib.") ||
    m == "requests" ||
    m.has_prefix("requests.") ||
    m == "httpx" ||
    m == "aiohttp" ||
    m == "ftplib" ||
    m == "smtplib" ||
    m == "webbrowser" ||
    m == "shutil" ||
    m == "pathlib" ||
    m == "tempfile" ||
    m == "glob" {
    return true
  }
  if (m == "builtins" || m == "__builtin__" || m == "io") && q == "open" {
    return true
  }
  if (m == "os" || m == "posix" || m == "nt") &&
    (
      q == "remove" ||
      q == "unlink" ||
      q == "rmdir" ||
      q == "chmod" ||
      q == "chown" ||
      q == "rename" ||
      q == "environ" ||
      q == "getenv" ||
      q == "listdir" ||
      q == "walk"
    ) {
    return true
  }
  false
}

///|
fn is_allowed_by_policy(m : String, q : String, policy : Policy) -> Bool {
  match policy {
    StrictData => false
    NumPySafe => is_numpy_safe(m, q) || is_basic_stdlib_safe(m, q)
    PyTorchSafe =>
      is_pytorch_safe(m, q) || is_numpy_safe(m, q) || is_basic_stdlib_safe(m, q)
    Custom(allow~, ..) => pair_in_list(m, q, allow)
  }
}

///|
fn is_basic_stdlib_safe(m : String, q : String) -> Bool {
  if m == "collections" &&
    (q == "OrderedDict" || q == "defaultdict" || q == "deque") {
    return true
  }
  if (m == "builtins" || m == "__builtin__") &&
    (
      q == "set" ||
      q == "frozenset" ||
      q == "slice" ||
      q == "bytearray" ||
      q == "bytes" ||
      q == "complex" ||
      q == "range" ||
      q == "dict" ||
      q == "list" ||
      q == "tuple"
    ) {
    return true
  }
  if (m == "_codecs" || m == "codecs") && q == "encode" {
    return true
  }
  false
}

///|
fn is_numpy_safe(m : String, q : String) -> Bool {
  if (m == "numpy.core.multiarray" || m == "numpy._core.multiarray") &&
    (q == "_reconstruct" || q == "scalar") {
    return true
  }
  if m == "numpy" && (q == "ndarray" || q == "dtype") {
    return true
  }
  false
}

///|
fn is_pytorch_safe(m : String, q : String) -> Bool {
  if m == "torch._utils" &&
    (
      q == "_rebuild_tensor" ||
      q == "_rebuild_tensor_v2" ||
      q == "_rebuild_tensor_v3" ||
      q == "_rebuild_parameter" ||
      q == "_rebuild_qtensor" ||
      q == "_rebuild_device_tensor_from_numpy"
    ) {
    return true
  }
  if m == "torch" &&
    (
      q == "Size" ||
      q == "FloatStorage" ||
      q == "DoubleStorage" ||
      q == "HalfStorage" ||
      q == "BFloat16Storage" ||
      q == "IntStorage" ||
      q == "LongStorage" ||
      q == "ShortStorage" ||
      q == "CharStorage" ||
      q == "ByteStorage" ||
      q == "BoolStorage" ||
      q == "ComplexFloatStorage" ||
      q == "ComplexDoubleStorage" ||
      q == "QUInt8Storage" ||
      q == "QInt8Storage" ||
      q == "QInt32Storage" ||
      q == "UntypedStorage" ||
      q == "float32" ||
      q == "float16" ||
      q == "bfloat16" ||
      q == "float64" ||
      q == "int64" ||
      q == "int32" ||
      q == "int16" ||
      q == "int8" ||
      q == "uint8" ||
      q == "bool"
    ) {
    return true
  }
  if m == "torch.storage" && q == "_TypedStorage" {
    return true
  }
  false
}

///|
fn pair_in_list(m : String, q : String, list : Array[(String, String)]) -> Bool {
  for item in list {
    if (item.0 == m || item.0 == "*") && (item.1 == q || item.1 == "*") {
      return true
    }
  }
  false
}
