///|
/// All 68 CPython Pickle opcodes across Protocols 0 through 5 (aligned with CPython 3.14 `pickletools`).
#derive(Debug, Eq, Compare, Hash)
pub(all) enum Opcode {
  // Integers
  Int
  BinInt
  BinInt1
  BinInt2
  Long
  Long1
  Long4
  // Strings & Bytes
  StringOp
  BinString
  ShortBinString
  BinBytes
  ShortBinBytes
  BinBytes8
  ByteArray8
  NextBuffer
  ReadOnlyBuffer
  // Singleton constants
  NoneOp
  NewTrue
  NewFalse
  // Unicode strings
  Unicode
  ShortBinUnicode
  BinUnicode
  BinUnicode8
  // Floats
  Float
  BinFloat
  // Lists
  EmptyList
  Append
  Appends
  List
  // Tuples
  EmptyTuple
  Tuple
  Tuple1
  Tuple2
  Tuple3
  // Dicts
  EmptyDict
  Dict
  SetItem
  SetItems
  // Sets
  EmptySet
  AddItems
  FrozenSet
  // Stack manipulation
  Pop
  Dup
  Mark
  PopMark
  // Memo table
  Get
  BinGet
  LongBinGet
  Put
  BinPut
  LongBinPut
  Memoize
  // Extension registry
  Ext1
  Ext2
  Ext4
  // Object construction & globals
  Global
  StackGlobal
  Reduce
  Build
  Inst
  Obj
  NewObj
  NewObjEx
  // Stream framing & control
  Proto
  Stop
  Frame
  // Persistent IDs
  PersId
  BinPersId
}

///|
/// Decode a raw opcode byte into its strongly typed `Opcode` variant.
pub fn Opcode::from_byte(b : Byte) -> Opcode? {
  match b {
    b'\x49' => Some(Int)
    b'\x4a' => Some(BinInt)
    b'\x4b' => Some(BinInt1)
    b'\x4d' => Some(BinInt2)
    b'\x4c' => Some(Long)
    b'\x8a' => Some(Long1)
    b'\x8b' => Some(Long4)
    b'\x53' => Some(StringOp)
    b'\x54' => Some(BinString)
    b'\x55' => Some(ShortBinString)
    b'\x42' => Some(BinBytes)
    b'\x43' => Some(ShortBinBytes)
    b'\x8e' => Some(BinBytes8)
    b'\x96' => Some(ByteArray8)
    b'\x97' => Some(NextBuffer)
    b'\x98' => Some(ReadOnlyBuffer)
    b'\x4e' => Some(NoneOp)
    b'\x88' => Some(NewTrue)
    b'\x89' => Some(NewFalse)
    b'\x56' => Some(Unicode)
    b'\x8c' => Some(ShortBinUnicode)
    b'\x58' => Some(BinUnicode)
    b'\x8d' => Some(BinUnicode8)
    b'\x46' => Some(Float)
    b'\x47' => Some(BinFloat)
    b'\x5d' => Some(EmptyList)
    b'\x61' => Some(Append)
    b'\x65' => Some(Appends)
    b'\x6c' => Some(List)
    b'\x29' => Some(EmptyTuple)
    b'\x74' => Some(Tuple)
    b'\x85' => Some(Tuple1)
    b'\x86' => Some(Tuple2)
    b'\x87' => Some(Tuple3)
    b'\x7d' => Some(EmptyDict)
    b'\x64' => Some(Dict)
    b'\x73' => Some(SetItem)
    b'\x75' => Some(SetItems)
    b'\x8f' => Some(EmptySet)
    b'\x90' => Some(AddItems)
    b'\x91' => Some(FrozenSet)
    b'\x30' => Some(Pop)
    b'\x32' => Some(Dup)
    b'\x28' => Some(Mark)
    b'\x31' => Some(PopMark)
    b'\x67' => Some(Get)
    b'\x68' => Some(BinGet)
    b'\x6a' => Some(LongBinGet)
    b'\x70' => Some(Put)
    b'\x71' => Some(BinPut)
    b'\x72' => Some(LongBinPut)
    b'\x94' => Some(Memoize)
    b'\x82' => Some(Ext1)
    b'\x83' => Some(Ext2)
    b'\x84' => Some(Ext4)
    b'\x63' => Some(Global)
    b'\x93' => Some(StackGlobal)
    b'\x52' => Some(Reduce)
    b'\x62' => Some(Build)
    b'\x69' => Some(Inst)
    b'\x6f' => Some(Obj)
    b'\x81' => Some(NewObj)
    b'\x92' => Some(NewObjEx)
    b'\x80' => Some(Proto)
    b'\x2e' => Some(Stop)
    b'\x95' => Some(Frame)
    b'\x50' => Some(PersId)
    b'\x51' => Some(BinPersId)
    _ => None
  }
}

///|
/// Return the wire byte for this opcode.
pub fn Opcode::to_byte(self : Opcode) -> Byte {
  match self {
    Int => b'\x49'
    BinInt => b'\x4a'
    BinInt1 => b'\x4b'
    BinInt2 => b'\x4d'
    Long => b'\x4c'
    Long1 => b'\x8a'
    Long4 => b'\x8b'
    StringOp => b'\x53'
    BinString => b'\x54'
    ShortBinString => b'\x55'
    BinBytes => b'\x42'
    ShortBinBytes => b'\x43'
    BinBytes8 => b'\x8e'
    ByteArray8 => b'\x96'
    NextBuffer => b'\x97'
    ReadOnlyBuffer => b'\x98'
    NoneOp => b'\x4e'
    NewTrue => b'\x88'
    NewFalse => b'\x89'
    Unicode => b'\x56'
    ShortBinUnicode => b'\x8c'
    BinUnicode => b'\x58'
    BinUnicode8 => b'\x8d'
    Float => b'\x46'
    BinFloat => b'\x47'
    EmptyList => b'\x5d'
    Append => b'\x61'
    Appends => b'\x65'
    List => b'\x6c'
    EmptyTuple => b'\x29'
    Tuple => b'\x74'
    Tuple1 => b'\x85'
    Tuple2 => b'\x86'
    Tuple3 => b'\x87'
    EmptyDict => b'\x7d'
    Dict => b'\x64'
    SetItem => b'\x73'
    SetItems => b'\x75'
    EmptySet => b'\x8f'
    AddItems => b'\x90'
    FrozenSet => b'\x91'
    Pop => b'\x30'
    Dup => b'\x32'
    Mark => b'\x28'
    PopMark => b'\x31'
    Get => b'\x67'
    BinGet => b'\x68'
    LongBinGet => b'\x6a'
    Put => b'\x70'
    BinPut => b'\x71'
    LongBinPut => b'\x72'
    Memoize => b'\x94'
    Ext1 => b'\x82'
    Ext2 => b'\x83'
    Ext4 => b'\x84'
    Global => b'\x63'
    StackGlobal => b'\x93'
    Reduce => b'\x52'
    Build => b'\x62'
    Inst => b'\x69'
    Obj => b'\x6f'
    NewObj => b'\x81'
    NewObjEx => b'\x92'
    Proto => b'\x80'
    Stop => b'\x2e'
    Frame => b'\x95'
    PersId => b'\x50'
    BinPersId => b'\x51'
  }
}

///|
/// Canonical CPython `pickletools` opcode name.
pub fn Opcode::name(self : Opcode) -> String {
  match self {
    Int => "INT"
    BinInt => "BININT"
    BinInt1 => "BININT1"
    BinInt2 => "BININT2"
    Long => "LONG"
    Long1 => "LONG1"
    Long4 => "LONG4"
    StringOp => "STRING"
    BinString => "BINSTRING"
    ShortBinString => "SHORT_BINSTRING"
    BinBytes => "BINBYTES"
    ShortBinBytes => "SHORT_BINBYTES"
    BinBytes8 => "BINBYTES8"
    ByteArray8 => "BYTEARRAY8"
    NextBuffer => "NEXT_BUFFER"
    ReadOnlyBuffer => "READONLY_BUFFER"
    NoneOp => "NONE"
    NewTrue => "NEWTRUE"
    NewFalse => "NEWFALSE"
    Unicode => "UNICODE"
    ShortBinUnicode => "SHORT_BINUNICODE"
    BinUnicode => "BINUNICODE"
    BinUnicode8 => "BINUNICODE8"
    Float => "FLOAT"
    BinFloat => "BINFLOAT"
    EmptyList => "EMPTY_LIST"
    Append => "APPEND"
    Appends => "APPENDS"
    List => "LIST"
    EmptyTuple => "EMPTY_TUPLE"
    Tuple => "TUPLE"
    Tuple1 => "TUPLE1"
    Tuple2 => "TUPLE2"
    Tuple3 => "TUPLE3"
    EmptyDict => "EMPTY_DICT"
    Dict => "DICT"
    SetItem => "SETITEM"
    SetItems => "SETITEMS"
    EmptySet => "EMPTY_SET"
    AddItems => "ADDITEMS"
    FrozenSet => "FROZENSET"
    Pop => "POP"
    Dup => "DUP"
    Mark => "MARK"
    PopMark => "POP_MARK"
    Get => "GET"
    BinGet => "BINGET"
    LongBinGet => "LONG_BINGET"
    Put => "PUT"
    BinPut => "BINPUT"
    LongBinPut => "LONG_BINPUT"
    Memoize => "MEMOIZE"
    Ext1 => "EXT1"
    Ext2 => "EXT2"
    Ext4 => "EXT4"
    Global => "GLOBAL"
    StackGlobal => "STACK_GLOBAL"
    Reduce => "REDUCE"
    Build => "BUILD"
    Inst => "INST"
    Obj => "OBJ"
    NewObj => "NEWOBJ"
    NewObjEx => "NEWOBJ_EX"
    Proto => "PROTO"
    Stop => "STOP"
    Frame => "FRAME"
    PersId => "PERSID"
    BinPersId => "BINPERSID"
  }
}

///|
/// Minimum Pickle protocol version in which this opcode was introduced.
pub fn Opcode::min_protocol(self : Opcode) -> Int32 {
  match self {
    Int
    | Long
    | StringOp
    | NoneOp
    | Unicode
    | Float
    | Append
    | List
    | Tuple
    | Dict
    | SetItem
    | Pop
    | Dup
    | Mark
    | Get
    | Put
    | Global
    | Reduce
    | Build
    | Inst
    | Stop
    | PersId => 0
    BinInt
    | BinInt1
    | BinInt2
    | BinString
    | ShortBinString
    | BinUnicode
    | BinFloat
    | EmptyList
    | Appends
    | EmptyTuple
    | EmptyDict
    | SetItems
    | PopMark
    | BinGet
    | LongBinGet
    | BinPut
    | LongBinPut
    | Obj
    | BinPersId => 1
    Long1
    | Long4
    | NewTrue
    | NewFalse
    | Tuple1
    | Tuple2
    | Tuple3
    | Ext1
    | Ext2
    | Ext4
    | NewObj
    | Proto => 2
    BinBytes | ShortBinBytes => 3
    BinBytes8
    | ShortBinUnicode
    | BinUnicode8
    | EmptySet
    | AddItems
    | FrozenSet
    | Memoize
    | StackGlobal
    | NewObjEx
    | Frame => 4
    ByteArray8 | NextBuffer | ReadOnlyBuffer => 5
  }
}

///|
pub impl Show for Opcode with fn output(self, logger) {
  logger.write_string(self.name())
}

///|
/// Decoded operand payload for a Pickle bytecode instruction.
#derive(Debug, Eq)
pub(all) enum OpArg {
  NoArg
  IntArg(Int32)
  UInt64Arg(UInt64)
  BigIntArg(@bigint.BigInt)
  FloatArg(Double)
  BoolArg(Bool)
  StrArg(String)
  BytesArg(Bytes)
  PairArg(String, String)
}

///|
/// Single decoded Pickle bytecode instruction with exact byte span.
#derive(Debug, Eq)
pub(all) struct Instruction {
  offset : Int32
  length : Int32
  opcode : Opcode
  arg : OpArg
  proto : Int32
}

///|
/// All 68 opcodes in canonical CPython `pickletools` order.
pub fn all_opcodes() -> Array[Opcode] {
  [
    Int,
    BinInt,
    BinInt1,
    BinInt2,
    Long,
    Long1,
    Long4,
    StringOp,
    BinString,
    ShortBinString,
    BinBytes,
    ShortBinBytes,
    BinBytes8,
    ByteArray8,
    NextBuffer,
    ReadOnlyBuffer,
    NoneOp,
    NewTrue,
    NewFalse,
    Unicode,
    ShortBinUnicode,
    BinUnicode,
    BinUnicode8,
    Float,
    BinFloat,
    EmptyList,
    Append,
    Appends,
    List,
    EmptyTuple,
    Tuple,
    Tuple1,
    Tuple2,
    Tuple3,
    EmptyDict,
    Dict,
    SetItem,
    SetItems,
    EmptySet,
    AddItems,
    FrozenSet,
    Pop,
    Dup,
    Mark,
    PopMark,
    Get,
    BinGet,
    LongBinGet,
    Put,
    BinPut,
    LongBinPut,
    Memoize,
    Ext1,
    Ext2,
    Ext4,
    Global,
    StackGlobal,
    Reduce,
    Build,
    Inst,
    Obj,
    NewObj,
    NewObjEx,
    Proto,
    Stop,
    Frame,
    PersId,
    BinPersId,
  ]
}
