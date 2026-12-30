///|
/// Reasons for rejecting a file. Offsets count bytes from its start.
#derive(Debug, Eq)
pub(all) suberror SealError {
  /// The data ends early.
  Truncated(offset~ : Int32)
  /// There is no SEAL header where one is required.
  NotSeal(offset~ : Int32)
  /// The format version is not 4.0 to 4.7.
  UnsupportedVersion(major~ : Int32, minor~ : Int32)
  /// The file is compressed. Save it with `compr_mode_type::none`.
  Compressed(mode~ : Int32)
  /// A header states another size than the object has.
  WrongSize(offset~ : Int32, stated~ : UInt64)
  /// A field has a value that is not allowed.
  InvalidField(name~ : String, offset~ : Int32, value~ : UInt64)
  /// The object was made with other parameters, or at a level other than the
  /// first one, for example after modulus switching.
  ParameterMismatch
  /// The second polynomial was replaced by a random seed. Save a ciphertext or
  /// key object instead of a `Serializable`.
  Seeded
  /// The parameters are not acceptable, for example because they are insecure.
  Params(@params.ParamsError)
  /// The structure is sound but the contents are not.
  Contents(@bfv.BfvError)
}

///|
let magic : UInt64 = 0xa15e

///|
const HEADER_SIZE : Int32 = 16

///|
/// IEEE 754 bits of 1.0, the only scale BFV uses.
let scale_one : UInt64 = 0x3ff0000000000000

///|
priv struct Reader {
  data : Bytes
  mut position : Int32
}

///|
fn Reader::word(self : Reader, width : Int32) -> UInt64 raise SealError {
  let start = self.position
  if self.data.length() - start < width {
    raise Truncated(offset=start)
  }
  // Two 32-bit halves, because 64-bit shifts are slow on js.
  let mut low = 0U
  let mut high = 0U
  for i = 0; i < width; i = i + 1 {
    let byte = self.data[start + i].to_uint()
    if i < 4 {
      low = low | (byte << (8 * i))
    } else {
      high = high | (byte << (8 * (i - 4)))
    }
  }
  self.position = start + width
  if high == 0 {
    low.to_uint64()
  } else {
    (high.to_uint64() << 32) | low.to_uint64()
  }
}

///|
/// Read a field that can have only one value.
fn Reader::expect(
  self : Reader,
  name : String,
  width : Int32,
  expected : UInt64,
) -> Unit raise SealError {
  let offset = self.position
  let value = self.word(width)
  if value != expected {
    raise InvalidField(name~, offset~, value~)
  }
}

///|
/// Read a header and return the offset at which its object must end.
fn Reader::header(self : Reader) -> Int32 raise SealError {
  let offset = self.position
  if self.word(2) != magic || self.word(1) != HEADER_SIZE.to_uint64() {
    raise NotSeal(offset~)
  }
  let major = self.word(1).to_int()
  let minor = self.word(1).to_int()
  if major != 4 || minor > 7 {
    raise UnsupportedVersion(major~, minor~)
  }
  let mode = self.word(1).to_int()
  if mode != 0 {
    raise Compressed(mode~)
  }
  self.expect("reserved", 2, 0)
  let stated = self.word(8)
  if stated < HEADER_SIZE.to_uint64() {
    raise WrongSize(offset~, stated~)
  }
  if stated > (self.data.length() - offset).to_uint64() {
    raise Truncated(offset=self.data.length())
  }
  offset + stated.to_int()
}

///|
/// Read one object whose contents `body` reads, and check its stated size.
fn[T] Reader::object(
  self : Reader,
  body : () -> T raise SealError,
) -> T raise SealError {
  let offset = self.position
  let end = self.header()
  let result = body()
  if self.position != end {
    raise WrongSize(offset~, stated=(end - offset).to_uint64())
  }
  result
}

///|
/// Read a file that consists of exactly one object.
fn[T] read_file(
  data : Bytes,
  body : (Reader) -> T raise SealError,
) -> T raise SealError {
  let reader = { data, position: 0, }
  let result = reader.object(() => body(reader))
  if reader.position != data.length() {
    raise WrongSize(offset=0, stated=reader.position.to_uint64())
  }
  result
}

///|
fn Reader::expect_id(
  self : Reader,
  id : @params.ParmsId,
) -> Unit raise SealError {
  let start = self.position
  if self.data.length() - start < 32 {
    raise Truncated(offset=start)
  }
  let expected = id.to_bytes()
  for i in 0..<32 {
    if self.data[start + i] != expected[i] {
      raise ParameterMismatch
    }
  }
  self.position = start + 32
}

///|
/// `count` words that are known to be present, because the header was checked
/// against the length of the data and `count` against the parameters.
fn Reader::words(
  self : Reader,
  count : Int32,
) -> FixedArray[UInt64] raise SealError {
  if (self.data.length() - self.position) / 8 < count {
    raise Truncated(offset=self.data.length())
  }
  let out = FixedArray::make(count, 0UL)
  for i in 0..<count {
    out[i] = self.word(8)
  }
  out
}

///|
/// A growing byte buffer. Key files reach tens of megabytes, which is too much
/// for an array with one element object per byte on js.
priv struct Writer {
  mut data : FixedArray[Byte]
  mut length : Int32
}

///|
fn Writer::push(self : Writer, byte : Byte) -> Unit {
  if self.length == self.data.length() {
    let larger = FixedArray::make(2 * self.length, b'\x00')
    self.data.blit_to(larger, len=self.length)
    self.data = larger
  }
  self.data[self.length] = byte
  self.length = self.length + 1
}

///|
fn Writer::word(self : Writer, value : UInt64, width : Int32) -> Unit {
  let low = value.to_uint()
  let high = (value >> 32).to_uint()
  for i = 0; i < width; i = i + 1 {
    let half = if i < 4 { low >> (8 * i) } else { high >> (8 * (i - 4)) }
    self.push((half & 0xff).to_byte())
  }
}

///|
fn Writer::id(self : Writer, id : @params.ParmsId) -> Unit {
  for byte in id.to_bytes() {
    self.push(byte)
  }
}

///|
fn Writer::object(self : Writer, body : () -> Unit) -> Unit {
  let start = self.length
  self.word(magic, 2)
  self.word(HEADER_SIZE.to_uint64(), 1)
  // Format version 4.0, no compression, reserved.
  self.word(4, 1)
  self.word(0, 4)
  self.word(0, 8)
  body()
  let size = self.length - start
  for i in 0..<4 {
    self.data[start + 8 + i] = ((size >> (8 * i)) & 0xff).to_byte()
  }
}

///|
fn write_file(body : (Writer) -> Unit) -> Bytes {
  let writer = { data: FixedArray::make(256, b'\x00'), length: 0, }
  writer.object(() => body(writer))
  Bytes::from_array(writer.data[:writer.length])
}
