///|
/// Structured metadata extracted safely from symbolic PyTorch tensor reconstruction nodes
/// (`torch._utils._rebuild_tensor_v2` / `_rebuild_tensor`) without running Python or PyTorch.
#derive(Debug, Eq, ToJson)
pub(all) struct TensorDescriptor {
  name : String
  storage_type : String
  storage_key : String
  device : String
  storage_numel : Int64
  storage_offset : Int64
  shape : Array[Int64]
  stride : Array[Int64]
  requires_grad : Bool
}

///|
/// Walk a symbolically decoded Pickle `Value` (such as a PyTorch `state_dict` / `OrderedDict`)
/// and extract all recognized tensor descriptors without executing code.
pub fn extract_pytorch_tensors(root : @types.Value) -> Array[TensorDescriptor] {
  let out : Array[TensorDescriptor] = []
  walk_tensors(root, "", out, 32)
  out
}

///|
fn walk_tensors(
  v : @types.Value,
  prefix : String,
  out : Array[TensorDescriptor],
  depth : Int32,
) -> Unit {
  if depth <= 0 {
    return
  }
  match try_parse_tensor(v, prefix) {
    Some(desc) => {
      out.push(desc)
      return
    }
    None => ()
  }
  let next = depth - 1
  match v {
    @types.PDict(entries) =>
      for pair in entries {
        let key = match pair.0 {
          @types.PStr(k) => if prefix.is_empty() { k } else { "\{prefix}.\{k}" }
          other =>
            if prefix.is_empty() {
              other.to_python_repr()
            } else {
              "\{prefix}.\{other.to_python_repr()}"
            }
        }
        walk_tensors(pair.1, key, out, next)
      }
    @types.PList(xs) | @types.PTuple(xs) =>
      for i, item in xs {
        let key = if prefix.is_empty() { "[\{i}]" } else { "\{prefix}[\{i}]" }
        walk_tensors(item, key, out, next)
      }
    @types.PBuild(target~, state~) => {
      // OrderedDict populated via SETITEMS wraps entries in Build(target, PTuple([PTuple([k, v]), ...]))
      match state {
        @types.PTuple(items) =>
          for item in items {
            match item {
              @types.PTuple([@types.PStr(k), val]) => {
                let key = if prefix.is_empty() { k } else { "\{prefix}.\{k}" }
                walk_tensors(val, key, out, next)
              }
              _ => walk_tensors(item, prefix, out, next)
            }
          }
        _ => walk_tensors(state, prefix, out, next)
      }
      walk_tensors(target, prefix, out, next)
    }
    @types.PReduce(callable~, args~) =>
      // collections.OrderedDict([('layer.weight', tensor), ...])
      match callable {
        @types.PGlobal(module_name="collections", qualname="OrderedDict") =>
          match args {
            @types.PTuple([@types.PList(pairs)]) =>
              for pair in pairs {
                match pair {
                  @types.PTuple([@types.PStr(k), val]) => {
                    let key = if prefix.is_empty() {
                      k
                    } else {
                      "\{prefix}.\{k}"
                    }
                    walk_tensors(val, key, out, next)
                  }
                  _ => ()
                }
              }
            _ => walk_tensors(args, prefix, out, next)
          }
        _ => walk_tensors(args, prefix, out, next)
      }
    _ => ()
  }
}

///|
fn try_parse_tensor(v : @types.Value, name : String) -> TensorDescriptor? {
  match v {
    @types.PReduce(
      callable=@types.PGlobal(module_name="torch._utils", qualname=qn),
      args=@types.PTuple(args),
    ) if qn == "_rebuild_tensor_v2" || qn == "_rebuild_tensor" => {
      if args.length() < 4 {
        return None
      }
      let (storage_type, storage_key, device, storage_numel) = parse_storage_persid(
        args[0],
      )
      let storage_offset = extract_int64(args[1]).unwrap_or(0L)
      let shape = extract_int64_seq(args[2])
      let stride = extract_int64_seq(args[3])
      let requires_grad = if args.length() >= 5 {
        match args[4] {
          @types.PBool(b) => b
          _ => false
        }
      } else {
        false
      }
      Some({
        name: if name.is_empty() {
          "<root>"
        } else {
          name
        },
        storage_type,
        storage_key,
        device,
        storage_numel,
        storage_offset,
        shape,
        stride,
        requires_grad,
      })
    }
    _ => None
  }
}

///|
fn parse_storage_persid(v : @types.Value) -> (String, String, String, Int64) {
  match v {
    @types.PPersId(@types.PTuple(parts)) if parts.length() >= 5 => {
      // Standard PyTorch persistent_id: ('storage', FloatStorage, '0', 'cpu', 1024)
      let st = match parts[1] {
        @types.PGlobal(module_name~, qualname~) => "\{module_name}.\{qualname}"
        other => other.to_python_repr()
      }
      let key = match parts[2] {
        @types.PStr(s) => s
        other => other.to_python_repr()
      }
      let dev = match parts[3] {
        @types.PStr(s) => s
        other => other.to_python_repr()
      }
      let numel = extract_int64(parts[4]).unwrap_or(0L)
      (st, key, dev, numel)
    }
    other => (other.to_python_repr(), "", "unknown", 0L)
  }
}

///|
fn extract_int64(v : @types.Value) -> Int64? {
  match v {
    @types.PInt(n) => Some(n.to_int64())
    _ => None
  }
}

///|
fn extract_int64_seq(v : @types.Value) -> Array[Int64] {
  let out : Array[Int64] = []
  match v {
    @types.PTuple(xs) | @types.PList(xs) =>
      for x in xs {
        match extract_int64(x) {
          Some(n) => out.push(n)
          None => ()
        }
      }
    _ => ()
  }
  out
}
