///|
/// Metadata for a single file entry parsed from a ZIP / PyTorch `.pt` archive central directory.
#derive(Debug, Eq, ToJson)
pub(all) struct ZipEntry {
  name : String
  compression_method : Int32
  crc32 : UInt32
  compressed_size : Int32
  uncompressed_size : Int32
  local_header_offset : Int32
  data_offset : Int32
}

///|
/// Structural inspection result for a ZIP container (such as a PyTorch `.pt` / `.pth` checkpoint).
#derive(Debug, Eq)
pub(all) struct ZipArchive {
  entries : Array[ZipEntry]
  leading_bytes : Int32
  trailing_bytes : Int32
  anomalies : Array[String]
}

///|
/// Return `true` if `data` appears to be a ZIP container (starts with local file header
/// `PK\x03\x04` or empty archive EOCD `PK\x05\x06`, or contains a valid EOCD trailer).
pub fn is_zip(data : BytesView) -> Bool {
  if data.length() < 22 {
    return false
  }
  if data[0] == b'P' &&
    data[1] == b'K' &&
    (
      (data[2] == b'\x03' && data[3] == b'\x04') ||
      (data[2] == b'\x05' && data[3] == b'\x06')
    ) {
    return true
  }
  find_eocd(data) is Some(_)
}

///|
/// Parse a ZIP / PyTorch `.pt` archive's Central Directory and Local File Headers safely
/// without external dependencies or decompression bombs.
pub fn parse_zip(data : BytesView) -> ZipArchive raise @types.PickleError {
  let len = data.length()
  if len < 22 {
    raise @types.InvalidArchive(detail="file shorter than 22-byte ZIP EOCD")
  }
  let eocd_off = match find_eocd(data) {
    Some(off) => off
    None =>
      raise @types.InvalidArchive(
        detail="End-Of-Central-Directory signature (PK\\x05\\x06) not found",
      )
  }
  let entry_count = read_u16_le(data, eocd_off + 10)
  let cd_size = read_u32_le(data, eocd_off + 12).reinterpret_as_int()
  let cd_offset = read_u32_le(data, eocd_off + 16).reinterpret_as_int()
  let comment_len = read_u16_le(data, eocd_off + 20)
  let eocd_end = eocd_off + 22 + comment_len
  let trailing_bytes = if eocd_end <= len { len - eocd_end } else { 0 }

  if cd_offset < 0 || cd_size < 0 || cd_offset + cd_size > len {
    raise @types.InvalidArchive(
      detail="central directory range (\{cd_offset}..\{cd_offset + cd_size}) out of bounds",
    )
  }

  let entries : Array[ZipEntry] = []
  let anomalies : Array[String] = []
  let seen_names : Map[String, Int32] = Map([])
  let mut min_local_off : Int32 = len
  let mut pos = cd_offset
  let cd_end = cd_offset + cd_size

  for _ in 0..<entry_count {
    if pos + 46 > cd_end {
      raise @types.InvalidArchive(
        detail="truncated central directory header at byte \{pos}",
      )
    }
    if !(data[pos] == b'P' &&
      data[pos + 1] == b'K' &&
      data[pos + 2] == b'\x01' &&
      data[pos + 3] == b'\x02') {
      raise @types.InvalidArchive(
        detail="invalid central directory signature at byte \{pos}",
      )
    }
    let comp_method = read_u16_le(data, pos + 10)
    let crc32 = read_u32_le(data, pos + 16)
    let comp_u = read_u32_le(data, pos + 20)
    let uncomp_u = read_u32_le(data, pos + 24)
    let name_len = read_u16_le(data, pos + 28)
    let extra_len = read_u16_le(data, pos + 30)
    let cmt_len = read_u16_le(data, pos + 32)
    let local_off = read_u32_le(data, pos + 42).reinterpret_as_int()

    let name_start = pos + 46
    let name_end = name_start + name_len
    if name_end + extra_len + cmt_len > cd_end {
      raise @types.InvalidArchive(
        detail="central directory entry overflows directory bounds",
      )
    }
    let name = @utf8.decode_lossy(data[name_start:name_end])
    if name.contains("..") || name.has_prefix("/") || name.has_prefix("\\") {
      anomalies.push("path traversal entry name detected: '\{name}'")
    }
    let prev_count = seen_names.get(name).unwrap_or(0)
    if prev_count > 0 {
      anomalies.push("duplicate archive entry name (shadowing risk): '\{name}'")
    }
    seen_names[name] = prev_count + 1

    if local_off < 0 || local_off + 30 > len {
      raise @types.InvalidArchive(
        detail="local file header offset \{local_off} out of bounds for '\{name}'",
      )
    }
    if !(data[local_off] == b'P' &&
      data[local_off + 1] == b'K' &&
      data[local_off + 2] == b'\x03' &&
      data[local_off + 3] == b'\x04') {
      raise @types.InvalidArchive(
        detail="invalid local file header signature at \{local_off} for '\{name}'",
      )
    }
    if local_off < min_local_off {
      min_local_off = local_off
    }
    let l_name_len = read_u16_le(data, local_off + 26)
    let l_extra_len = read_u16_le(data, local_off + 28)
    let data_offset = local_off + 30 + l_name_len + l_extra_len
    let compressed_size = comp_u.reinterpret_as_int()
    let uncompressed_size = uncomp_u.reinterpret_as_int()
    if compressed_size < 0 || data_offset + compressed_size > len {
      raise @types.InvalidArchive(
        detail="entry payload out of bounds for '\{name}'",
      )
    }

    entries.push({
      name,
      compression_method: comp_method,
      crc32,
      compressed_size,
      uncompressed_size,
      local_header_offset: local_off,
      data_offset,
    })
    pos = name_end + extra_len + cmt_len
  }

  let leading_bytes = if entries.is_empty() { 0 } else { min_local_off }
  if leading_bytes > 0 {
    anomalies.push(
      "ZIP polyglot warning: \{leading_bytes} leading bytes precede first ZIP local header",
    )
  }
  if trailing_bytes > 0 {
    anomalies.push(
      "ZIP polyglot warning: \{trailing_bytes} trailing bytes follow EOCD",
    )
  }
  { entries, leading_bytes, trailing_bytes, anomalies, }
}

///|
/// Return the uncompressed raw payload view for a STORED (`method == 0`) ZIP entry.
pub fn ZipEntry::read_stored(
  self : ZipEntry,
  archive_bytes : BytesView,
) -> BytesView raise @types.PickleError {
  if self.compression_method != 0 {
    raise @types.InvalidArchive(
      detail="entry '\{self.name}' uses compression method \{self.compression_method}; only STORED (method=0, PyTorch default) is supported without external inflate",
    )
  }
  archive_bytes[self.data_offset:self.data_offset + self.compressed_size]
}

///|
/// Locate all Pickle payload entries inside a PyTorch `.pt`/`.pth` ZIP archive (e.g. `*/data.pkl`, `*.pkl`).
pub fn ZipArchive::pickle_entries(self : ZipArchive) -> Array[ZipEntry] {
  let out : Array[ZipEntry] = []
  for e in self.entries {
    if e.name.has_suffix(".pkl") ||
      e.name.has_suffix("/data.pkl") ||
      e.name == "data.pkl" {
      out.push(e)
    }
  }
  out
}

///|
fn find_eocd(data : BytesView) -> Int32? {
  let len = data.length()
  let min_pos = if len > 65557 { len - 65557 } else { 0 }
  let mut i = len - 22
  while i >= min_pos {
    if data[i] == b'P' &&
      data[i + 1] == b'K' &&
      data[i + 2] == b'\x05' &&
      data[i + 3] == b'\x06' {
      return Some(i)
    }
    i -= 1
  }
  None
}

///|
fn read_u16_le(data : BytesView, off : Int32) -> Int32 {
  data[off].to_int() | (data[off + 1].to_int() << 8)
}

///|
fn read_u32_le(data : BytesView, off : Int32) -> UInt32 {
  data[off].to_uint() |
  (data[off + 1].to_uint() << 8) |
  (data[off + 2].to_uint() << 16) |
  (data[off + 3].to_uint() << 24)
}
