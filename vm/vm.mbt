///|
/// Category of security-relevant or structural operation observed during symbolic VM execution.
#derive(Debug, Eq)
pub(all) enum EventKind {
  GlobalImport(module_name~ : String, qualname~ : String)
  DynamicStackGlobal
  CallReduce
  CallNewObj
  CallNewObjEx
  CallInst(module_name~ : String, class_name~ : String)
  CallObj
  ApplyBuild
  ExtRegistry(code~ : Int32)
  PersistentLoad
  OutOfBandBuffer(index~ : Int32)
}

///|
/// A recorded execution trace event with exact bytecode offset, symbolic expression,
/// and whether its produced value was discarded via `POP` / `POP_MARK` (classic hidden-payload pattern).
#derive(Debug, Eq)
pub(all) struct TraceEvent {
  offset : Int32
  opcode : @types.Opcode
  kind : EventKind
  expr : @types.Value
  mut discarded : Bool
}

///|
/// Complete output of symbolically executing a Pickle bytecode stream.
#derive(Debug, Eq)
pub(all) struct ExecResult {
  value : @types.Value
  stream : @codec.DecodedStream
  events : Array[TraceEvent]
  memo_count : Int32
  max_stack_depth : Int32
  cycle_detected : Bool
  discarded_call_count : Int32
}

///|
priv enum VmVal {
  Atom(@types.Value)
  TupleVal(Array[VmVal])
  FrozenSetVal(Array[VmVal])
  HeapRef(Int32)
  StackGlobalVal(VmVal, VmVal)
  PersIdVal(VmVal)
  ReduceVal(VmVal, VmVal, Int32)
  NewObjVal(VmVal, VmVal, Int32)
  NewObjExVal(VmVal, VmVal, VmVal, Int32)
  InstVal(String, String, Array[VmVal], Int32)
  ObjVal(VmVal, Array[VmVal], Int32)
  BuildVal(VmVal, VmVal, Int32)
}

///|
priv enum HeapObj {
  HList(Array[VmVal])
  HDict(Array[(VmVal, VmVal)])
  HSet(Array[VmVal])
  HMutObj(mut inner~ : VmVal, event_idx~ : Int32)
}

///|
/// Convenience helper: decode bytecode bytes and execute them symbolically in one step.
pub fn execute_bytes(
  data : BytesView,
  limits~ : @types.DecodeLimits = @types.DecodeLimits::default(),
) -> ExecResult raise @types.PickleError {
  let stream = @codec.decode_stream(data, limits~)
  execute_stream(stream, limits~)
}

///|
/// Symbolically execute a pre-decoded Pickle stream without running any external code.
pub fn execute_stream(
  stream : @codec.DecodedStream,
  limits~ : @types.DecodeLimits = @types.DecodeLimits::default(),
) -> ExecResult raise @types.PickleError {
  let stack : Array[VmVal] = []
  let metastack : Array[Array[VmVal]] = []
  let memo : Map[Int32, VmVal] = Map([])
  let arena : Array[HeapObj] = []
  let events : Array[TraceEvent] = []
  let mut max_stack : Int32 = 0
  let mut buffer_idx : Int32 = 0

  fn total_stack_depth() -> Int32 {
    let mut n = stack.length()
    for frame in metastack {
      n += frame.length()
    }
    n
  }

  fn push_val(v : VmVal, offset : Int32) -> Unit raise @types.PickleError {
    stack.push(v)
    let depth = total_stack_depth()
    if depth > max_stack {
      max_stack = depth
    }
    if depth > limits.max_stack_depth {
      raise @types.LimitExceeded(offset~, limit="max_stack_depth", value=depth)
    }
  }

  fn pop_val(
    offset : Int32,
    op : @types.Opcode,
  ) -> VmVal raise @types.PickleError {
    match stack.pop() {
      Some(v) => v
      None => raise @types.StackUnderflow(offset~, opcode=op.name())
    }
  }

  fn peek_val(
    offset : Int32,
    op : @types.Opcode,
  ) -> VmVal raise @types.PickleError {
    if stack.is_empty() {
      raise @types.StackUnderflow(offset~, opcode=op.name())
    }
    stack[stack.length() - 1]
  }

  fn pop_mark(
    offset : Int32,
    op : @types.Opcode,
  ) -> Array[VmVal] raise @types.PickleError {
    match metastack.pop() {
      Some(prev) => {
        let items : Array[VmVal] = []
        for x in stack {
          items.push(x)
        }
        stack.clear()
        for x in prev {
          stack.push(x)
        }
        items
      }
      None => raise @types.MissingMark(offset~, opcode=op.name())
    }
  }

  fn alloc_heap(
    obj : HeapObj,
    offset : Int32,
  ) -> VmVal raise @types.PickleError {
    if arena.length() >= limits.max_container_items {
      raise @types.LimitExceeded(
        offset~,
        limit="max_container_items",
        value=arena.length(),
      )
    }
    let id = arena.length()
    arena.push(obj)
    HeapRef(id)
  }

  fn put_memo(
    key : Int32,
    v : VmVal,
    offset : Int32,
  ) -> Unit raise @types.PickleError {
    if !memo.contains(key) && memo.length() >= limits.max_memo_entries {
      raise @types.LimitExceeded(
        offset~,
        limit="max_memo_entries",
        value=memo.length(),
      )
    }
    memo[key] = v
  }

  fn mark_discarded(v : VmVal) -> Unit {
    match v {
      HeapRef(id) =>
        match arena[id] {
          HMutObj(event_idx~, ..) =>
            if event_idx >= 0 && event_idx < events.length() {
              events[event_idx].discarded = true
            }
          _ => ()
        }
      ReduceVal(_, _, idx)
      | NewObjVal(_, _, idx)
      | NewObjExVal(_, _, _, idx)
      | InstVal(_, _, _, idx)
      | ObjVal(_, _, idx)
      | BuildVal(_, _, idx) =>
        if idx >= 0 && idx < events.length() {
          events[idx].discarded = true
        }
      _ => ()
    }
  }

  fn record_event(
    offset : Int32,
    opcode : @types.Opcode,
    kind : EventKind,
    v : VmVal,
  ) -> Int32 {
    let idx = events.length()
    let cycle_flag : Ref[Bool] = Ref::{ val: false, }
    let mat = materialize(
      v,
      arena,
      Map([]),
      limits.max_nesting_depth,
      cycle_flag,
    )
    events.push({ offset, opcode, kind, expr: mat, discarded: false, })
    idx
  }

  let mut stopped = false
  for inst in stream.instructions {
    let off = inst.offset
    let op = inst.opcode
    match op {
      @types.Proto | @types.Frame => ()
      @types.Stop => {
        stopped = true
        break
      }

      // Primitives
      @types.NoneOp => push_val(Atom(@types.PNone), off)
      @types.NewTrue => push_val(Atom(@types.PBool(true)), off)
      @types.NewFalse => push_val(Atom(@types.PBool(false)), off)
      @types.Int =>
        match inst.arg {
          @types.BoolArg(b) => push_val(Atom(@types.PBool(b)), off)
          @types.BigIntArg(n) => push_val(Atom(@types.PInt(n)), off)
          _ => ()
        }
      @types.BinInt | @types.BinInt1 | @types.BinInt2 =>
        match inst.arg {
          @types.IntArg(n) => push_val(Atom(@types.Value::int(n)), off)
          _ => ()
        }
      @types.Long | @types.Long1 | @types.Long4 =>
        match inst.arg {
          @types.BigIntArg(n) => push_val(Atom(@types.PInt(n)), off)
          _ => ()
        }
      @types.Float | @types.BinFloat =>
        match inst.arg {
          @types.FloatArg(f) => push_val(Atom(@types.PFloat(f)), off)
          _ => ()
        }
      @types.StringOp
      | @types.BinString
      | @types.ShortBinString
      | @types.Unicode
      | @types.ShortBinUnicode
      | @types.BinUnicode
      | @types.BinUnicode8 =>
        match inst.arg {
          @types.StrArg(s) => push_val(Atom(@types.PStr(s)), off)
          _ => ()
        }
      @types.ShortBinBytes | @types.BinBytes | @types.BinBytes8 =>
        match inst.arg {
          @types.BytesArg(bs) => push_val(Atom(@types.PBytes(bs)), off)
          _ => ()
        }
      @types.ByteArray8 =>
        match inst.arg {
          @types.BytesArg(bs) => push_val(Atom(@types.PByteArray(bs)), off)
          _ => ()
        }
      @types.NextBuffer => {
        let idx = buffer_idx
        buffer_idx += 1
        let v = Atom(@types.POutOfBandBuffer(index=idx, is_readonly=false))
        ignore(record_event(off, op, OutOfBandBuffer(index=idx), v))
        push_val(v, off)
      }
      @types.ReadOnlyBuffer => {
        let top = pop_val(off, op)
        let updated = match top {
          Atom(@types.POutOfBandBuffer(index~, ..)) =>
            Atom(@types.POutOfBandBuffer(index~, is_readonly=true))
          other => other
        }
        push_val(updated, off)
      }

      // Stack & Mark manipulation
      @types.Mark => {
        let saved : Array[VmVal] = []
        for x in stack {
          saved.push(x)
        }
        stack.clear()
        metastack.push(saved)
      }
      @types.Pop =>
        if stack.is_empty() {
          // CPython: POP with empty current stack pops up to last MARK
          let dropped = pop_mark(off, op)
          for x in dropped {
            mark_discarded(x)
          }
        } else {
          let dropped = pop_val(off, op)
          mark_discarded(dropped)
        }
      @types.PopMark => {
        let dropped = pop_mark(off, op)
        for x in dropped {
          mark_discarded(x)
        }
      }
      @types.Dup => {
        let top = peek_val(off, op)
        push_val(top, off)
      }

      // Lists
      @types.EmptyList => push_val(alloc_heap(HList([]), off), off)
      @types.List => {
        let items = pop_mark(off, op)
        push_val(alloc_heap(HList(items), off), off)
      }
      @types.Append => {
        let item = pop_val(off, op)
        let target = peek_val(off, op)
        append_to_list(target, [item], arena, off, op, limits)
      }
      @types.Appends => {
        let items = pop_mark(off, op)
        let target = peek_val(off, op)
        append_to_list(target, items, arena, off, op, limits)
      }

      // Tuples
      @types.EmptyTuple => push_val(TupleVal([]), off)
      @types.Tuple => {
        let items = pop_mark(off, op)
        push_val(TupleVal(items), off)
      }
      @types.Tuple1 => {
        let a = pop_val(off, op)
        push_val(TupleVal([a]), off)
      }
      @types.Tuple2 => {
        let b = pop_val(off, op)
        let a = pop_val(off, op)
        push_val(TupleVal([a, b]), off)
      }
      @types.Tuple3 => {
        let c = pop_val(off, op)
        let b = pop_val(off, op)
        let a = pop_val(off, op)
        push_val(TupleVal([a, b, c]), off)
      }

      // Dicts
      @types.EmptyDict => push_val(alloc_heap(HDict([]), off), off)
      @types.Dict => {
        let items = pop_mark(off, op)
        if items.length() % 2 != 0 {
          raise @types.InvalidStackType(
            offset=off,
            opcode="DICT",
            detail="odd number of stack items (\{items.length()})",
          )
        }
        let pairs : Array[(VmVal, VmVal)] = []
        let mut i = 0
        while i + 1 < items.length() {
          pairs.push((items[i], items[i + 1]))
          i += 2
        }
        push_val(alloc_heap(HDict(pairs), off), off)
      }
      @types.SetItem => {
        let val = pop_val(off, op)
        let key = pop_val(off, op)
        let target = peek_val(off, op)
        set_dict_items(target, [(key, val)], arena, off, op, limits)
      }
      @types.SetItems => {
        let items = pop_mark(off, op)
        if items.length() % 2 != 0 {
          raise @types.InvalidStackType(
            offset=off,
            opcode="SETITEMS",
            detail="odd number of stack items (\{items.length()})",
          )
        }
        let pairs : Array[(VmVal, VmVal)] = []
        let mut i = 0
        while i + 1 < items.length() {
          pairs.push((items[i], items[i + 1]))
          i += 2
        }
        let target = peek_val(off, op)
        set_dict_items(target, pairs, arena, off, op, limits)
      }

      // Sets
      @types.EmptySet => push_val(alloc_heap(HSet([]), off), off)
      @types.AddItems => {
        let items = pop_mark(off, op)
        let target = peek_val(off, op)
        add_set_items(target, items, arena, off, op, limits)
      }
      @types.FrozenSet => {
        let items = pop_mark(off, op)
        push_val(FrozenSetVal(items), off)
      }

      // Memo table
      @types.Put | @types.BinPut | @types.LongBinPut =>
        match inst.arg {
          @types.IntArg(key) => {
            let top = peek_val(off, op)
            put_memo(key, top, off)
          }
          _ => ()
        }
      @types.Memoize => {
        let top = peek_val(off, op)
        let key = memo.length()
        put_memo(key, top, off)
      }
      @types.Get | @types.BinGet | @types.LongBinGet =>
        match inst.arg {
          @types.IntArg(key) =>
            match memo.get(key) {
              Some(v) => push_val(v, off)
              None => raise @types.MissingMemo(offset=off, key~)
            }
          _ => ()
        }

      // Extension registry
      @types.Ext1 | @types.Ext2 | @types.Ext4 =>
        match inst.arg {
          @types.IntArg(code) => {
            let v = Atom(@types.PExt(code))
            ignore(record_event(off, op, ExtRegistry(code~), v))
            push_val(v, off)
          }
          _ => ()
        }

      // Globals & Object Construction (purely symbolic — zero execution!)
      @types.Global =>
        match inst.arg {
          @types.PairArg(mod_name, qual_name) => {
            let v = Atom(
              @types.PGlobal(module_name=mod_name, qualname=qual_name),
            )
            ignore(
              record_event(
                off,
                op,
                GlobalImport(module_name=mod_name, qualname=qual_name),
                v,
              ),
            )
            push_val(v, off)
          }
          _ => ()
        }
      @types.StackGlobal => {
        let name_v = pop_val(off, op)
        let mod_v = pop_val(off, op)
        match (mod_v, name_v) {
          (Atom(@types.PStr(m)), Atom(@types.PStr(n))) => {
            let v = Atom(@types.PGlobal(module_name=m, qualname=n))
            ignore(
              record_event(off, op, GlobalImport(module_name=m, qualname=n), v),
            )
            push_val(v, off)
          }
          _ => {
            let v = StackGlobalVal(mod_v, name_v)
            ignore(record_event(off, op, DynamicStackGlobal, v))
            push_val(v, off)
          }
        }
      }
      @types.Reduce => {
        let args = pop_val(off, op)
        let callable = pop_val(off, op)
        let temp = ReduceVal(callable, args, -1)
        let ev_idx = record_event(off, op, CallReduce, temp)
        let node = ReduceVal(callable, args, ev_idx)
        let handle = alloc_heap(HMutObj(inner=node, event_idx=ev_idx), off)
        push_val(handle, off)
      }
      @types.NewObj => {
        let args = pop_val(off, op)
        let cls = pop_val(off, op)
        let temp = NewObjVal(cls, args, -1)
        let ev_idx = record_event(off, op, CallNewObj, temp)
        let node = NewObjVal(cls, args, ev_idx)
        let handle = alloc_heap(HMutObj(inner=node, event_idx=ev_idx), off)
        push_val(handle, off)
      }
      @types.NewObjEx => {
        let kwargs = pop_val(off, op)
        let args = pop_val(off, op)
        let cls = pop_val(off, op)
        let temp = NewObjExVal(cls, args, kwargs, -1)
        let ev_idx = record_event(off, op, CallNewObjEx, temp)
        let node = NewObjExVal(cls, args, kwargs, ev_idx)
        let handle = alloc_heap(HMutObj(inner=node, event_idx=ev_idx), off)
        push_val(handle, off)
      }
      @types.Inst =>
        match inst.arg {
          @types.PairArg(mod_name, cls_name) => {
            let args = pop_mark(off, op)
            let temp = InstVal(mod_name, cls_name, args, -1)
            let ev_idx = record_event(
              off,
              op,
              CallInst(module_name=mod_name, class_name=cls_name),
              temp,
            )
            let node = InstVal(mod_name, cls_name, args, ev_idx)
            let handle = alloc_heap(HMutObj(inner=node, event_idx=ev_idx), off)
            push_val(handle, off)
          }
          _ => ()
        }
      @types.Obj => {
        let items = pop_mark(off, op)
        if items.is_empty() {
          raise @types.StackUnderflow(offset=off, opcode="OBJ")
        }
        let cls = items[0]
        let args : Array[VmVal] = []
        for i in 1..<items.length() {
          args.push(items[i])
        }
        let temp = ObjVal(cls, args, -1)
        let ev_idx = record_event(off, op, CallObj, temp)
        let node = ObjVal(cls, args, ev_idx)
        let handle = alloc_heap(HMutObj(inner=node, event_idx=ev_idx), off)
        push_val(handle, off)
      }
      @types.Build => {
        let state = pop_val(off, op)
        let target = peek_val(off, op)
        let temp = BuildVal(target, state, -1)
        let ev_idx = record_event(off, op, ApplyBuild, temp)
        match target {
          HeapRef(id) =>
            match arena[id] {
              HMutObj(inner~, ..) as cell =>
                cell.inner = BuildVal(inner, state, ev_idx)
              _ => {
                ignore(pop_val(off, op))
                push_val(BuildVal(target, state, ev_idx), off)
              }
            }
          _ => {
            ignore(pop_val(off, op))
            push_val(BuildVal(target, state, ev_idx), off)
          }
        }
      }
      @types.PersId =>
        match inst.arg {
          @types.StrArg(s) => {
            let v = PersIdVal(Atom(@types.PStr(s)))
            ignore(record_event(off, op, PersistentLoad, v))
            push_val(v, off)
          }
          _ => ()
        }
      @types.BinPersId => {
        let id = pop_val(off, op)
        let v = PersIdVal(id)
        ignore(record_event(off, op, PersistentLoad, v))
        push_val(v, off)
      }
    }
  }

  if !stopped {
    raise @types.MissingStop(offset=stream.bytes_consumed)
  }
  let top = match stack.pop() {
    Some(v) => v
    None =>
      raise @types.StackUnderflow(offset=stream.bytes_consumed, opcode="STOP")
  }
  let cycle_flag : Ref[Bool] = Ref::{ val: false, }
  let value = materialize(
    top,
    arena,
    Map([]),
    limits.max_nesting_depth,
    cycle_flag,
  )
  let mut discarded_calls : Int32 = 0
  for ev in events {
    if ev.discarded {
      discarded_calls += 1
    }
  }
  {
    value,
    stream,
    events,
    memo_count: memo.length(),
    max_stack_depth: max_stack,
    cycle_detected: cycle_flag.val,
    discarded_call_count: discarded_calls,
  }
}

///|
fn append_to_list(
  target : VmVal,
  items : Array[VmVal],
  arena : Array[HeapObj],
  offset : Int32,
  op : @types.Opcode,
  limits : @types.DecodeLimits,
) -> Unit raise @types.PickleError {
  match target {
    HeapRef(id) =>
      match arena[id] {
        HList(xs) => {
          if xs.length() + items.length() > limits.max_container_items {
            raise @types.LimitExceeded(
              offset~,
              limit="max_container_items",
              value=xs.length() + items.length(),
            )
          }
          for x in items {
            xs.push(x)
          }
        }
        HMutObj(inner~, ..) as cell => {
          // Support custom list-like subclasses (e.g. UserList) symbolically
          let arr = match inner {
            ReduceVal(_, _, _)
            | NewObjVal(_, _, _)
            | NewObjExVal(_, _, _, _)
            | InstVal(_, _, _, _)
            | ObjVal(_, _, _)
            | BuildVal(_, _, _) => {
              let args : Array[VmVal] = [inner]
              for x in items {
                args.push(x)
              }
              ObjVal(
                Atom(
                  @types.PGlobal(
                    module_name="__moonpickle__",
                    qualname="append",
                  ),
                ),
                args,
                -1,
              )
            }
            other => other
          }
          cell.inner = arr
        }
        _ =>
          raise @types.InvalidStackType(
            offset~,
            opcode=op.name(),
            detail="expected list below stack top",
          )
      }
    _ =>
      raise @types.InvalidStackType(
        offset~,
        opcode=op.name(),
        detail="expected list below stack top",
      )
  }
}

///|
fn set_dict_items(
  target : VmVal,
  pairs : Array[(VmVal, VmVal)],
  arena : Array[HeapObj],
  offset : Int32,
  op : @types.Opcode,
  limits : @types.DecodeLimits,
) -> Unit raise @types.PickleError {
  match target {
    HeapRef(id) =>
      match arena[id] {
        HDict(entries) => {
          if entries.length() + pairs.length() > limits.max_container_items {
            raise @types.LimitExceeded(
              offset~,
              limit="max_container_items",
              value=entries.length() + pairs.length(),
            )
          }
          for p in pairs {
            entries.push(p)
          }
        }
        HMutObj(inner~, ..) as cell => {
          // Custom dict subclasses such as `collections.OrderedDict` populated via SETITEM/SETITEMS
          let kv_list : Array[VmVal] = []
          for p in pairs {
            kv_list.push(TupleVal([p.0, p.1]))
          }
          cell.inner = BuildVal(inner, TupleVal(kv_list), -1)
        }
        _ =>
          raise @types.InvalidStackType(
            offset~,
            opcode=op.name(),
            detail="expected dict below stack top",
          )
      }
    _ =>
      raise @types.InvalidStackType(
        offset~,
        opcode=op.name(),
        detail="expected dict below stack top",
      )
  }
}

///|
fn add_set_items(
  target : VmVal,
  items : Array[VmVal],
  arena : Array[HeapObj],
  offset : Int32,
  op : @types.Opcode,
  limits : @types.DecodeLimits,
) -> Unit raise @types.PickleError {
  match target {
    HeapRef(id) =>
      match arena[id] {
        HSet(xs) => {
          if xs.length() + items.length() > limits.max_container_items {
            raise @types.LimitExceeded(
              offset~,
              limit="max_container_items",
              value=xs.length() + items.length(),
            )
          }
          for x in items {
            xs.push(x)
          }
        }
        _ =>
          raise @types.InvalidStackType(
            offset~,
            opcode=op.name(),
            detail="expected set below stack top",
          )
      }
    _ =>
      raise @types.InvalidStackType(
        offset~,
        opcode=op.name(),
        detail="expected set below stack top",
      )
  }
}

///|
fn materialize(
  v : VmVal,
  arena : Array[HeapObj],
  visiting : Map[Int32, Bool],
  depth : Int32,
  cycle_flag : Ref[Bool],
) -> @types.Value {
  if depth <= 0 {
    return @types.PMemoRef(-1)
  }
  let next = depth - 1
  match v {
    Atom(a) => a
    TupleVal(xs) =>
      @types.PTuple(
        xs.map(x => materialize(x, arena, visiting, next, cycle_flag)),
      )
    FrozenSetVal(xs) =>
      @types.PFrozenSet(
        xs.map(x => materialize(x, arena, visiting, next, cycle_flag)),
      )
    StackGlobalVal(m, n) =>
      @types.PStackGlobal(
        module_val=materialize(m, arena, visiting, next, cycle_flag),
        name_val=materialize(n, arena, visiting, next, cycle_flag),
      )
    PersIdVal(id) =>
      @types.PPersId(materialize(id, arena, visiting, next, cycle_flag))
    ReduceVal(c, a, _) =>
      @types.PReduce(
        callable=materialize(c, arena, visiting, next, cycle_flag),
        args=materialize(a, arena, visiting, next, cycle_flag),
      )
    NewObjVal(c, a, _) =>
      @types.PNewObj(
        cls=materialize(c, arena, visiting, next, cycle_flag),
        args=materialize(a, arena, visiting, next, cycle_flag),
      )
    NewObjExVal(c, a, kw, _) =>
      @types.PNewObjEx(
        cls=materialize(c, arena, visiting, next, cycle_flag),
        args=materialize(a, arena, visiting, next, cycle_flag),
        kwargs=materialize(kw, arena, visiting, next, cycle_flag),
      )
    InstVal(m, n, args, _) =>
      @types.PInst(
        module_name=m,
        class_name=n,
        args=args.map(x => materialize(x, arena, visiting, next, cycle_flag)),
      )
    ObjVal(c, args, _) =>
      @types.PObj(
        cls=materialize(c, arena, visiting, next, cycle_flag),
        args=args.map(x => materialize(x, arena, visiting, next, cycle_flag)),
      )
    BuildVal(t, s, _) =>
      @types.PBuild(
        target=materialize(t, arena, visiting, next, cycle_flag),
        state=materialize(s, arena, visiting, next, cycle_flag),
      )
    HeapRef(id) => {
      if visiting.contains(id) {
        cycle_flag.val = true
        return @types.PMemoRef(id)
      }
      visiting[id] = true
      let out = match arena[id] {
        HList(xs) =>
          @types.PList(
            xs.map(x => materialize(x, arena, visiting, next, cycle_flag)),
          )
        HDict(entries) => {
          let res : Array[(@types.Value, @types.Value)] = []
          for p in entries {
            res.push(
              (
                materialize(p.0, arena, visiting, next, cycle_flag),
                materialize(p.1, arena, visiting, next, cycle_flag),
              ),
            )
          }
          @types.PDict(res)
        }
        HSet(xs) =>
          @types.PSet(
            xs.map(x => materialize(x, arena, visiting, next, cycle_flag)),
          )
        HMutObj(inner~, ..) =>
          materialize(inner, arena, visiting, next, cycle_flag)
      }
      visiting.remove(id)
      out
    }
  }
}
