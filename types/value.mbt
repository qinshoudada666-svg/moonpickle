///|
/// Safe symbolic representation of decoded Python Pickle values.
///
/// Crucially, callable and object-construction opcodes (`GLOBAL`, `STACK_GLOBAL`, `REDUCE`,
/// `NEWOBJ`, `NEWOBJ_EX`, `INST`, `OBJ`, `BUILD`) are preserved symbolically as AST nodes
/// without ever executing arbitrary code.
#derive(Debug, Eq)
pub(all) enum Value {
  PNone
  PBool(Bool)
  PInt(@bigint.BigInt)
  PFloat(Double)
  PStr(String)
  PBytes(Bytes)
  PByteArray(Bytes)
  PList(Array[Value])
  PTuple(Array[Value])
  PDict(Array[(Value, Value)])
  PSet(Array[Value])
  PFrozenSet(Array[Value])
  PGlobal(module_name~ : String, qualname~ : String)
  PStackGlobal(module_val~ : Value, name_val~ : Value)
  PExt(Int32)
  PPersId(Value)
  POutOfBandBuffer(index~ : Int32, is_readonly~ : Bool)
  PReduce(callable~ : Value, args~ : Value)
  PNewObj(cls~ : Value, args~ : Value)
  PNewObjEx(cls~ : Value, args~ : Value, kwargs~ : Value)
  PInst(module_name~ : String, class_name~ : String, args~ : Array[Value])
  PObj(cls~ : Value, args~ : Array[Value])
  PBuild(target~ : Value, state~ : Value)
  PMemoRef(Int32)
}

///|
/// Construct a `PInt` from a 32-bit integer.
pub fn Value::int(n : Int32) -> Value {
  PInt(@bigint.BigInt::from_int(n))
}

///|
/// Construct a `PInt` from a 64-bit integer.
pub fn Value::int64(n : Int64) -> Value {
  PInt(@bigint.BigInt::from_int64(n))
}

///|
/// Return `true` when this value consists strictly of inert passive data
/// (no symbolic globals, calls, extension codes, persistent IDs, or builds).
pub fn Value::is_pure_data(self : Value) -> Bool {
  match self {
    PNone
    | PBool(_)
    | PInt(_)
    | PFloat(_)
    | PStr(_)
    | PBytes(_)
    | PByteArray(_)
    | PMemoRef(_) => true
    PList(xs) | PTuple(xs) | PSet(xs) | PFrozenSet(xs) => {
      for x in xs {
        if !x.is_pure_data() {
          return false
        }
      }
      true
    }
    PDict(entries) => {
      for pair in entries {
        let (k, v) = pair
        if !k.is_pure_data() || !v.is_pure_data() {
          return false
        }
      }
      true
    }
    _ => false
  }
}

///|
/// Render a compact Python-like symbolic representation suitable for reports and CLI inspection.
pub fn Value::to_python_repr(self : Value, max_depth~ : Int32 = 16) -> String {
  let sb = StringBuilder()
  write_repr(self, sb, max_depth)
  sb.to_string()
}

///|
fn write_hex_bytes(bs : Bytes, sb : StringBuilder) -> Unit {
  let hex = "0123456789abcdef"
  for i in 0..<bs.length() {
    let b = bs[i].to_int()
    if b >= 0x20 && b <= 0x7e && b != 0x27 && b != 0x5c {
      sb.write_char(Int32::unsafe_to_char(b))
    } else if b == 0x0a {
      sb.write_string("\\n")
    } else if b == 0x0d {
      sb.write_string("\\r")
    } else if b == 0x09 {
      sb.write_string("\\t")
    } else if b == 0x5c {
      sb.write_string("\\\\")
    } else if b == 0x27 {
      sb.write_string("\\'")
    } else {
      sb.write_string("\\x")
      let hi = (b >> 4) & 0xf
      let lo = b & 0xf
      sb.write_char(hex.get_char(hi).unwrap_or('0'))
      sb.write_char(hex.get_char(lo).unwrap_or('0'))
    }
  }
}

///|
fn write_escaped_str(s : String, sb : StringBuilder) -> Unit {
  sb.write_char('"')
  for c in s {
    match c {
      '"' => sb.write_string("\\\"")
      '\\' => sb.write_string("\\\\")
      '\n' => sb.write_string("\\n")
      '\r' => sb.write_string("\\r")
      '\t' => sb.write_string("\\t")
      _ => sb.write_char(c)
    }
  }
  sb.write_char('"')
}

///|
fn write_repr(v : Value, sb : StringBuilder, depth : Int32) -> Unit {
  if depth <= 0 {
    sb.write_string("...")
    return
  }
  let next = depth - 1
  match v {
    PNone => sb.write_string("None")
    PBool(true) => sb.write_string("True")
    PBool(false) => sb.write_string("False")
    PInt(n) => sb.write_string(n.to_string())
    PFloat(f) =>
      if f.is_nan() {
        sb.write_string("float('nan')")
      } else if f.is_pos_inf() {
        sb.write_string("float('inf')")
      } else if f.is_neg_inf() {
        sb.write_string("float('-inf')")
      } else {
        sb.write_string(f.to_string())
      }
    PStr(s) => write_escaped_str(s, sb)
    PBytes(bs) => {
      sb.write_string("b'")
      write_hex_bytes(bs, sb)
      sb.write_char('\'')
    }
    PByteArray(bs) => {
      sb.write_string("bytearray(b'")
      write_hex_bytes(bs, sb)
      sb.write_string("')")
    }
    PList(xs) => {
      sb.write_char('[')
      for i, x in xs {
        if i > 0 {
          sb.write_string(", ")
        }
        write_repr(x, sb, next)
      }
      sb.write_char(']')
    }
    PTuple(xs) => {
      sb.write_char('(')
      for i, x in xs {
        if i > 0 {
          sb.write_string(", ")
        }
        write_repr(x, sb, next)
      }
      if xs.length() == 1 {
        sb.write_char(',')
      }
      sb.write_char(')')
    }
    PDict(entries) => {
      sb.write_char('{')
      for i, pair in entries {
        if i > 0 {
          sb.write_string(", ")
        }
        write_repr(pair.0, sb, next)
        sb.write_string(": ")
        write_repr(pair.1, sb, next)
      }
      sb.write_char('}')
    }
    PSet(xs) =>
      if xs.is_empty() {
        sb.write_string("set()")
      } else {
        sb.write_char('{')
        for i, x in xs {
          if i > 0 {
            sb.write_string(", ")
          }
          write_repr(x, sb, next)
        }
        sb.write_char('}')
      }
    PFrozenSet(xs) => {
      sb.write_string("frozenset([")
      for i, x in xs {
        if i > 0 {
          sb.write_string(", ")
        }
        write_repr(x, sb, next)
      }
      sb.write_string("])")
    }
    PGlobal(module_name~, qualname~) =>
      sb.write_string("\{module_name}.\{qualname}")
    PStackGlobal(module_val~, name_val~) => {
      sb.write_string("STACK_GLOBAL(")
      write_repr(module_val, sb, next)
      sb.write_string(", ")
      write_repr(name_val, sb, next)
      sb.write_char(')')
    }
    PExt(code) => sb.write_string("EXT(\{code})")
    PPersId(id) => {
      sb.write_string("PERSID(")
      write_repr(id, sb, next)
      sb.write_char(')')
    }
    POutOfBandBuffer(index~, is_readonly~) =>
      if is_readonly {
        sb.write_string("READONLY_BUFFER(\{index})")
      } else {
        sb.write_string("BUFFER(\{index})")
      }
    PReduce(callable~, args~) => {
      write_repr(callable, sb, next)
      match args {
        PTuple(items) => {
          sb.write_char('(')
          for i, item in items {
            if i > 0 {
              sb.write_string(", ")
            }
            write_repr(item, sb, next)
          }
          sb.write_char(')')
        }
        _ => {
          sb.write_string("(*")
          write_repr(args, sb, next)
          sb.write_char(')')
        }
      }
    }
    PNewObj(cls~, args~) => {
      sb.write_string("NEWOBJ(")
      write_repr(cls, sb, next)
      sb.write_string(", ")
      write_repr(args, sb, next)
      sb.write_char(')')
    }
    PNewObjEx(cls~, args~, kwargs~) => {
      sb.write_string("NEWOBJ_EX(")
      write_repr(cls, sb, next)
      sb.write_string(", ")
      write_repr(args, sb, next)
      sb.write_string(", ")
      write_repr(kwargs, sb, next)
      sb.write_char(')')
    }
    PInst(module_name~, class_name~, args~) => {
      sb.write_string("\{module_name}.\{class_name}(")
      for i, item in args {
        if i > 0 {
          sb.write_string(", ")
        }
        write_repr(item, sb, next)
      }
      sb.write_char(')')
    }
    PObj(cls~, args~) => {
      sb.write_string("OBJ(")
      write_repr(cls, sb, next)
      for item in args {
        sb.write_string(", ")
        write_repr(item, sb, next)
      }
      sb.write_char(')')
    }
    PBuild(target~, state~) => {
      sb.write_string("BUILD(")
      write_repr(target, sb, next)
      sb.write_string(", ")
      write_repr(state, sb, next)
      sb.write_char(')')
    }
    PMemoRef(slot) => sb.write_string("<memo#\{slot}>")
  }
}

///|
/// Convert a `Value` into a structured `Json` representation for downstream tooling and differential tests.
pub fn Value::to_json_value(self : Value) -> Json {
  match self {
    PNone => Json::null()
    PBool(b) => Json::boolean(b)
    PInt(n) => {
      let min_safe = @bigint.BigInt::from_int64(-9_007_199_254_740_991L)
      let max_safe = @bigint.BigInt::from_int64(9_007_199_254_740_991L)
      if n >= min_safe && n <= max_safe {
        Json::number(n.to_int64().to_double())
      } else {
        Json::object({
          "$type": Json::string("bigint"),
          "value": Json::string(n.to_string()),
        })
      }
    }
    PFloat(f) =>
      if f.is_nan() {
        Json::object({
          "$type": Json::string("float"),
          "value": Json::string("NaN"),
        })
      } else if f.is_pos_inf() {
        Json::object({
          "$type": Json::string("float"),
          "value": Json::string("Infinity"),
        })
      } else if f.is_neg_inf() {
        Json::object({
          "$type": Json::string("float"),
          "value": Json::string("-Infinity"),
        })
      } else {
        Json::number(f)
      }
    PStr(s) => Json::string(s)
    PBytes(bs) => {
      let arr : Array[Json] = []
      for i in 0..<bs.length() {
        arr.push(Json::number(bs[i].to_int().to_double()))
      }
      Json::object({ "$type": Json::string("bytes"), "data": Json::array(arr) })
    }
    PByteArray(bs) => {
      let arr : Array[Json] = []
      for i in 0..<bs.length() {
        arr.push(Json::number(bs[i].to_int().to_double()))
      }
      Json::object({
        "$type": Json::string("bytearray"),
        "data": Json::array(arr),
      })
    }
    PList(xs) => Json::array(xs.map(x => x.to_json_value()))
    PTuple(xs) =>
      Json::object({
        "$type": Json::string("tuple"),
        "items": Json::array(xs.map(x => x.to_json_value())),
      })
    PDict(entries) => {
      let mut all_str = true
      for pair in entries {
        if !(pair.0 is PStr(_)) {
          all_str = false
          break
        }
      }
      if all_str {
        let obj : Map[String, Json] = Map([])
        for pair in entries {
          match pair.0 {
            PStr(k) => obj[k] = pair.1.to_json_value()
            _ => ()
          }
        }
        Json::object(obj)
      } else {
        let arr : Array[Json] = []
        for pair in entries {
          arr.push(
            Json::array([pair.0.to_json_value(), pair.1.to_json_value()]),
          )
        }
        Json::object({
          "$type": Json::string("dict"),
          "entries": Json::array(arr),
        })
      }
    }
    PSet(xs) =>
      Json::object({
        "$type": Json::string("set"),
        "items": Json::array(xs.map(x => x.to_json_value())),
      })
    PFrozenSet(xs) =>
      Json::object({
        "$type": Json::string("frozenset"),
        "items": Json::array(xs.map(x => x.to_json_value())),
      })
    PGlobal(module_name~, qualname~) =>
      Json::object({
        "$type": Json::string("global"),
        "module": Json::string(module_name),
        "name": Json::string(qualname),
      })
    PStackGlobal(module_val~, name_val~) =>
      Json::object({
        "$type": Json::string("stack_global"),
        "module": module_val.to_json_value(),
        "name": name_val.to_json_value(),
      })
    PExt(code) =>
      Json::object({
        "$type": Json::string("ext"),
        "code": Json::number(code.to_double()),
      })
    PPersId(id) =>
      Json::object({ "$type": Json::string("persid"), "id": id.to_json_value() })
    POutOfBandBuffer(index~, is_readonly~) =>
      Json::object({
        "$type": Json::string("buffer"),
        "index": Json::number(index.to_double()),
        "readonly": Json::boolean(is_readonly),
      })
    PReduce(callable~, args~) =>
      Json::object({
        "$type": Json::string("reduce"),
        "callable": callable.to_json_value(),
        "args": args.to_json_value(),
      })
    PNewObj(cls~, args~) =>
      Json::object({
        "$type": Json::string("newobj"),
        "cls": cls.to_json_value(),
        "args": args.to_json_value(),
      })
    PNewObjEx(cls~, args~, kwargs~) =>
      Json::object({
        "$type": Json::string("newobj_ex"),
        "cls": cls.to_json_value(),
        "args": args.to_json_value(),
        "kwargs": kwargs.to_json_value(),
      })
    PInst(module_name~, class_name~, args~) =>
      Json::object({
        "$type": Json::string("inst"),
        "module": Json::string(module_name),
        "name": Json::string(class_name),
        "args": Json::array(args.map(x => x.to_json_value())),
      })
    PObj(cls~, args~) =>
      Json::object({
        "$type": Json::string("obj"),
        "cls": cls.to_json_value(),
        "args": Json::array(args.map(x => x.to_json_value())),
      })
    PBuild(target~, state~) =>
      Json::object({
        "$type": Json::string("build"),
        "target": target.to_json_value(),
        "state": state.to_json_value(),
      })
    PMemoRef(slot) =>
      Json::object({
        "$type": Json::string("memo_ref"),
        "slot": Json::number(slot.to_double()),
      })
  }
}

///|
pub impl @json.ToJson for Value with fn to_json(self) {
  self.to_json_value()
}
