///|
/// Longest modulus accepted by this package. The floating-point kernels used
/// on js and wasm-gc need it; native applies the same limit so that all
/// backends accept the same parameters.
pub const MAX_NTT_MODULUS_BITS : Int32 = 50

///|
/// Errors raised by ring construction and conversion.
#derive(Debug, Eq)
pub(all) suberror RingError {
  /// The degree is not a power of two between 2 and 32768.
  InvalidDegree(Int32)
  /// The modulus is too long, not prime, or not 1 modulo twice the degree.
  UnsupportedModulus(UInt64)
  /// An input has the wrong number of coefficients.
  LengthMismatch(expected~ : Int32, actual~ : Int32)
  /// A coefficient is not reduced.
  CoefficientOutOfRange(index~ : Int32, value~ : UInt64)
}

///|
/// Negacyclic NTT over Z_q[x]/(x^n + 1) in exact 64-bit integer arithmetic.
///
/// This is the engine behind `Ring` on native. It is public on every backend
/// as the oracle for the floating-point engine; on js it is very slow.
struct ReferenceRing {
  modulus : @modarith.Modulus
  /// Powers of the minimal 2n-th root of unity in bit-reversed order.
  roots : FixedArray[UInt64]
  roots_shoup : FixedArray[UInt64]
  /// `inv_roots[i]` is the inverse of `roots[i]`.
  inv_roots : FixedArray[UInt64]
  inv_roots_shoup : FixedArray[UInt64]
  inv_degree : UInt64
  inv_degree_shoup : UInt64
}

///|
/// floor(w * 2^64 / q) for w < q.
fn shoup_constant(w : UInt64, q : UInt64) -> UInt64 {
  let mut rem = w
  let mut quotient = 0UL
  for i = 0; i < 64; i = i + 1 {
    rem = rem << 1
    quotient = quotient << 1
    if rem >= q {
      rem = rem - q
      quotient = quotient | 1UL
    }
  }
  quotient
}

///|
/// x * w mod q for any 64-bit x, given the Shoup constant of w.
#inline
fn mul_shoup(x : UInt64, w : UInt64, w_shoup : UInt64, q : UInt64) -> UInt64 {
  let r = x * w - x.mul_hi(w_shoup) * q
  if r >= q {
    r - q
  } else {
    r
  }
}

///|
fn reverse_bits(x : Int32, bits : Int32) -> Int32 {
  let mut r = 0
  for i = 0; i < bits; i = i + 1 {
    r = (r << 1) | ((x >> i) & 1)
  }
  r
}

///|
/// Validated parameters and root tables shared by both engines.
priv struct Tables {
  modulus : @modarith.Modulus
  roots : FixedArray[UInt64]
  inv_roots : FixedArray[UInt64]
  inv_degree : UInt64
}

///|
fn Tables::new(degree : Int32, q : UInt64) -> Tables raise RingError {
  if degree < 2 || degree > 32768 || (degree & (degree - 1)) != 0 {
    raise InvalidDegree(degree)
  }
  if q >> MAX_NTT_MODULUS_BITS != 0UL {
    raise UnsupportedModulus(q)
  }
  let n = degree.to_uint64()
  try {
    let modulus = @modarith.Modulus::new(q)
    let root = modulus.minimal_root(2UL * n)
    let inv_root = modulus.inv(root)
    let bits = degree.ctz()
    let roots = FixedArray::make(degree, 1UL)
    let inv_roots = FixedArray::make(degree, 1UL)
    let mut power = 1UL
    let mut inv_power = 1UL
    for i = 0; i < degree; i = i + 1 {
      let j = reverse_bits(i, bits)
      roots[j] = power
      inv_roots[j] = inv_power
      power = modulus.mul(power, root)
      inv_power = modulus.mul(inv_power, inv_root)
    }
    { modulus, roots, inv_roots, inv_degree: modulus.inv(n), }
  } catch {
    _ => raise UnsupportedModulus(q)
  }
}

///|
pub fn ReferenceRing::new(
  degree : Int32,
  modulus : UInt64,
) -> ReferenceRing raise RingError {
  let t = Tables::new(degree, modulus)
  let q = modulus
  {
    modulus: t.modulus,
    roots: t.roots,
    roots_shoup: t.roots.map(w => shoup_constant(w, q)),
    inv_roots: t.inv_roots,
    inv_roots_shoup: t.inv_roots.map(w => shoup_constant(w, q)),
    inv_degree: t.inv_degree,
    inv_degree_shoup: shoup_constant(t.inv_degree, q),
  }
}

///|
/// In-place forward transform; natural order in, bit-reversed order out.
pub fn ReferenceRing::forward(
  self : ReferenceRing,
  a : FixedArray[UInt64],
) -> Unit {
  let q = self.modulus.value()
  let n = a.length()
  let mut half = n / 2
  let mut blocks = 1
  while blocks < n {
    for i = 0; i < blocks; i = i + 1 {
      let start = 2 * i * half
      let w = self.roots[blocks + i]
      let w_shoup = self.roots_shoup[blocks + i]
      for j = start; j < start + half; j = j + 1 {
        let u = a[j]
        let v = mul_shoup(a[j + half], w, w_shoup, q)
        let sum = u + v
        a[j] = if sum >= q { sum - q } else { sum }
        a[j + half] = if u >= v { u - v } else { u + q - v }
      }
    }
    blocks = blocks * 2
    half = half / 2
  }
}

///|
/// In-place inverse of `forward`, including the division by n.
pub fn ReferenceRing::inverse(
  self : ReferenceRing,
  a : FixedArray[UInt64],
) -> Unit {
  let q = self.modulus.value()
  let n = a.length()
  let mut half = 1
  let mut blocks = n / 2
  while blocks > 0 {
    for i = 0; i < blocks; i = i + 1 {
      let start = 2 * i * half
      let w = self.inv_roots[blocks + i]
      let w_shoup = self.inv_roots_shoup[blocks + i]
      for j = start; j < start + half; j = j + 1 {
        let u = a[j]
        let v = a[j + half]
        let sum = u + v
        a[j] = if sum >= q { sum - q } else { sum }
        a[j + half] = mul_shoup(u + q - v, w, w_shoup, q)
      }
    }
    blocks = blocks / 2
    half = half * 2
  }
  for i = 0; i < n; i = i + 1 {
    a[i] = mul_shoup(a[i], self.inv_degree, self.inv_degree_shoup, q)
  }
}
