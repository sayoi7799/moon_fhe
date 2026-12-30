///|
#derive(Debug, Eq)
pub(all) suberror EncoderError {
  /// Batching needs a prime plaintext modulus that is 1 modulo 2n. See
  /// `@params.batching_plain_modulus`.
  BatchingUnsupported(UInt64)
  /// There are more values than slots.
  TooManyValues(length~ : Int32, slots~ : Int32)
  /// An unsigned value is not below the plaintext modulus.
  ValueOutOfRange(index~ : Int32, value~ : UInt64)
  /// A signed value is outside [-(t-1)/2, (t-1)/2].
  SignedValueOutOfRange(index~ : Int32, value~ : Int64)
  /// The plaintext was made for other parameters.
  ParameterMismatch
}

///|
/// Packs n integers modulo t into one plaintext, so that adding or multiplying
/// ciphertexts acts on all of them at once, slot by slot.
///
/// A polynomial modulo x^n + 1 and t is determined by its values at the n roots
/// of x^n + 1. The slots are those values, in SEAL's order: two rows of n/2.
struct BatchEncoder {
  context : @params.Context
  ring : @ntt.Ring
  /// Position of each slot among the NTT values.
  positions : FixedArray[Int32]
}

///|
pub fn BatchEncoder::new(
  context : @params.Context,
) -> BatchEncoder raise EncoderError {
  let n = context.params().degree()
  let t = context.params().plain_modulus()
  let ring = @ntt.Ring::new(n, t) catch { _ => raise BatchingUnsupported(t) }
  let bits = n.ctz()
  let reverse = x => {
    let mut r = 0
    for i in 0..<bits {
      r = (r << 1) | ((x >> i) & 1)
    }
    r
  }
  // The roots are g^e for odd e. Slot i of the first row is the root with
  // e = 3^i, and slot i of the second row the one with e = -3^i. Rotating a row
  // then corresponds to replacing x with a power of x.
  let positions = FixedArray::make(n, 0)
  let mut exponent = 1
  for i in 0..<(n / 2) {
    positions[i] = reverse((exponent - 1) / 2)
    positions[n / 2 + i] = reverse((2 * n - exponent - 1) / 2)
    exponent = exponent * 3 % (2 * n)
  }
  { context, ring, positions, }
}

///|
/// Number of integers per plaintext, equal to the degree.
pub fn BatchEncoder::slots(self : BatchEncoder) -> Int32 {
  self.positions.length()
}

///|
/// Encode values below t. Unused slots are zero.
pub fn BatchEncoder::encode(
  self : BatchEncoder,
  values : ArrayView[UInt64],
) -> @bfv.Plaintext raise EncoderError {
  let slots = self.slots()
  if values.length() > slots {
    raise TooManyValues(length=values.length(), slots~)
  }
  let t = self.context.params().plain_modulus()
  let points = FixedArray::make(slots, 0UL)
  for index, value in values {
    if value >= t {
      raise ValueOutOfRange(index~, value~)
    }
    points[self.positions[index]] = value
  }
  try {
    let poly = self.ring.inverse(self.ring.from_residues(points))
    @bfv.Plaintext::from_coeffs(self.context, poly.to_residues()[:])
  } catch {
    _ => raise ParameterMismatch
  }
}

///|
/// The values of all slots.
pub fn BatchEncoder::decode(
  self : BatchEncoder,
  plaintext : @bfv.Plaintext,
) -> FixedArray[UInt64] raise EncoderError {
  let poly = self.ring.from_residues(plaintext.coeffs()) catch {
    _ => raise ParameterMismatch
  }
  let points = self.ring.forward(poly).to_residues()
  self.positions.map(position => points[position])
}

///|
/// Encode signed values of magnitude at most (t-1)/2.
pub fn BatchEncoder::encode_signed(
  self : BatchEncoder,
  values : ArrayView[Int64],
) -> @bfv.Plaintext raise EncoderError {
  let t = self.context.params().plain_modulus()
  // t is an odd prime of at most 32 bits.
  let limit = ((t - 1) / 2).reinterpret_as_int64()
  let residues = []
  for index, value in values {
    if value > limit || value < -limit {
      raise SignedValueOutOfRange(index~, value~)
    }
    residues.push(
      if value < 0 {
        t - (-value).reinterpret_as_uint64()
      } else {
        value.reinterpret_as_uint64()
      },
    )
  }
  self.encode(residues)
}

///|
/// The values of all slots, taken from [-(t-1)/2, (t-1)/2].
pub fn BatchEncoder::decode_signed(
  self : BatchEncoder,
  plaintext : @bfv.Plaintext,
) -> FixedArray[Int64] raise EncoderError {
  let t = self.context.params().plain_modulus()
  self
  .decode(plaintext)
  .map(value => {
    if value > (t - 1) / 2 {
      value.reinterpret_as_int64() - t.reinterpret_as_int64()
    } else {
      value.reinterpret_as_int64()
    }
  })
}
