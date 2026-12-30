///|
/// Largest supported modulus bit length. The bound keeps `a + b` and the
/// Barrett remainder (below `3q`) inside 64 bits.
pub const MAX_MODULUS_BITS : Int32 = 61

///|
/// Errors raised by modular arithmetic.
#derive(Debug, Eq)
pub(all) suberror ModError {
  /// The modulus is below 2 or longer than `MAX_MODULUS_BITS`.
  InvalidModulus(UInt64)
  /// `value` has no inverse modulo `modulus`.
  NotInvertible(value~ : UInt64, modulus~ : UInt64)
  /// No primitive root of unity of this order exists.
  NoRootOfUnity(order~ : UInt64, modulus~ : UInt64)
  /// A prime search received bad arguments or ran out of candidates.
  PrimeSearchFailed(factor~ : UInt64, bits~ : Int32, count~ : Int32)
}

///|
/// A modulus together with its Barrett constant `floor(2^128 / value)`.
///
/// Operands of every operation must already be reduced, except where noted.
#derive(Debug, Eq)
struct Modulus {
  value : UInt64
  ratio_hi : UInt64
  ratio_lo : UInt64
}

///|
pub fn Modulus::new(value : UInt64) -> Modulus raise ModError {
  if value < 2UL || value >> MAX_MODULUS_BITS != 0UL {
    raise InvalidModulus(value)
  }
  // Long division of 2^128 by value, one quotient bit at a time. The leading
  // one of the dividend is the initial remainder because value >= 2.
  let mut rem = 1UL
  let mut hi = 0UL
  let mut lo = 0UL
  for i = 0; i < 128; i = i + 1 {
    rem = rem << 1
    hi = (hi << 1) | (lo >> 63)
    lo = lo << 1
    if rem >= value {
      rem = rem - value
      lo = lo | 1UL
    }
  }
  { value, ratio_hi: hi, ratio_lo: lo, }
}

///|
pub fn Modulus::value(self : Modulus) -> UInt64 {
  self.value
}

///|
/// Number of significant bits of the modulus.
pub fn Modulus::bit_count(self : Modulus) -> Int32 {
  64 - self.value.clz()
}

///|
/// Reduce `hi * 2^64 + lo`. Requires `hi < value`.
fn Modulus::reduce_wide(self : Modulus, hi : UInt64, lo : UInt64) -> UInt64 {
  // Middle column of (hi, lo) * (ratio_hi, ratio_lo); the low column only
  // contributes its carry. The quotient estimate is at most 2 too small.
  let carry = lo.mul_hi(self.ratio_lo)
  let mid1 = lo * self.ratio_hi
  let sum1 = mid1 + carry
  let c1 = if sum1 < mid1 { 1UL } else { 0UL }
  let mid2 = hi * self.ratio_lo
  let sum2 = sum1 + mid2
  let c2 = if sum2 < sum1 { 1UL } else { 0UL }
  let quotient = hi * self.ratio_hi +
    lo.mul_hi(self.ratio_hi) +
    hi.mul_hi(self.ratio_lo) +
    c1 +
    c2
  let mut r = lo - quotient * self.value
  while r >= self.value {
    r = r - self.value
  }
  r
}

///|
/// Reduce an arbitrary 64-bit value.
pub fn Modulus::reduce(self : Modulus, x : UInt64) -> UInt64 {
  self.reduce_wide(0UL, x)
}

///|
pub fn Modulus::add(self : Modulus, a : UInt64, b : UInt64) -> UInt64 {
  let s = a + b
  if s >= self.value {
    s - self.value
  } else {
    s
  }
}

///|
pub fn Modulus::sub(self : Modulus, a : UInt64, b : UInt64) -> UInt64 {
  if a >= b {
    a - b
  } else {
    a + self.value - b
  }
}

///|
pub fn Modulus::neg(self : Modulus, a : UInt64) -> UInt64 {
  if a == 0UL {
    0UL
  } else {
    self.value - a
  }
}

///|
pub fn Modulus::mul(self : Modulus, a : UInt64, b : UInt64) -> UInt64 {
  self.reduce_wide(a.mul_hi(b), a * b)
}

///|
pub fn Modulus::pow(self : Modulus, base : UInt64, exponent : UInt64) -> UInt64 {
  let mut result = 1UL
  let mut square = base
  let mut e = exponent
  while e > 0UL {
    if (e & 1UL) == 1UL {
      result = self.mul(result, square)
    }
    square = self.mul(square, square)
    e = e >> 1
  }
  result
}

///|
/// Inverse by the extended Euclidean algorithm; the modulus may be composite.
pub fn Modulus::inv(self : Modulus, a : UInt64) -> UInt64 raise ModError {
  let mut r0 = self.value
  let mut r1 = a
  let mut t0 = 0UL
  let mut t1 = 1UL
  while r1 != 0UL {
    let q = r0 / r1
    let r2 = r0 - q * r1
    r0 = r1
    r1 = r2
    let t2 = self.sub(t0, self.mul(self.reduce(q), t1))
    t0 = t1
    t1 = t2
  }
  if r0 != 1UL {
    raise NotInvertible(value=a, modulus=self.value)
  }
  t0
}
