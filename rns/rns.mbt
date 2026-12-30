///|
/// A modulus Q = q_0 * ... * q_{k-1} of distinct primes, with the ring
/// Z_Q[x]/(x^n + 1) represented by its residues modulo each prime.
struct RnsBase {
  rings : Array[@ntt.Ring]
  product : @bigint.BigInt
  /// Q / q_i.
  cofactors : Array[@bigint.BigInt]
  /// (Q / q_i)^-1 mod q_i.
  inv_cofactors : Array[UInt64]
}

///|
#derive(Debug, Eq)
pub(all) suberror RnsError {
  /// The base has no primes.
  EmptyBase
  /// The same prime occurs twice.
  DuplicatePrime(UInt64)
  /// One of the primes does not support the degree.
  Ring(@ntt.RingError)
}

///|
fn RnsBase::from_rings(rings : Array[@ntt.Ring]) -> RnsBase raise RnsError {
  if rings.is_empty() {
    raise EmptyBase
  }
  let primes = rings.map(r => r.modulus().value())
  let mut product = @bigint.BigInt::from_int(1)
  for q in primes {
    product = product * @bigint.BigInt::from_uint64(q)
  }
  let cofactors = []
  let inv_cofactors = []
  for i, q in primes {
    let big_q = @bigint.BigInt::from_uint64(q)
    let cofactor = product / big_q
    cofactors.push(cofactor)
    let inverse = rings[i].modulus().inv((cofactor % big_q).to_uint64()) catch {
        _ => raise DuplicatePrime(q)
      }
    inv_cofactors.push(inverse)
  }
  { rings, product, cofactors, inv_cofactors, }
}

///|
pub fn RnsBase::new(
  degree : Int32,
  primes : Array[UInt64],
) -> RnsBase raise RnsError {
  let rings = []
  for q in primes {
    rings.push(@ntt.Ring::new(degree, q)) catch {
      e => raise Ring(e)
    }
  }
  RnsBase::from_rings(rings)
}

///|
/// The base without its last prime. Raises `EmptyBase` for a single prime.
pub fn RnsBase::drop_last(self : RnsBase) -> RnsBase raise RnsError {
  RnsBase::from_rings(self.rings[:self.rings.length() - 1].to_owned())
}

///|
pub fn RnsBase::size(self : RnsBase) -> Int32 {
  self.rings.length()
}

///|
pub fn RnsBase::degree(self : RnsBase) -> Int32 {
  self.rings[0].degree()
}

///|
pub fn RnsBase::ring(self : RnsBase, i : Int32) -> @ntt.Ring {
  self.rings[i]
}

///|
/// Q as an integer.
pub fn RnsBase::product(self : RnsBase) -> @bigint.BigInt {
  self.product
}

///|
/// An element of the ring: one polynomial per prime. Operations require
/// operands that belong to the base they are called on.
struct RnsPoly {
  limbs : Array[@ntt.Poly]
}

///|
pub fn RnsPoly::from_limbs(limbs : Array[@ntt.Poly]) -> RnsPoly {
  { limbs, }
}

///|
pub fn RnsPoly::limb(self : RnsPoly, i : Int32) -> @ntt.Poly {
  self.limbs[i]
}

///|
pub fn RnsPoly::size(self : RnsPoly) -> Int32 {
  self.limbs.length()
}

///|
pub fn RnsPoly::is_zero(self : RnsPoly) -> Bool {
  self.limbs.iter().all(limb => limb.is_zero())
}

///|
/// The residues modulo the first `count` primes.
pub fn RnsPoly::prefix(self : RnsPoly, count : Int32) -> RnsPoly {
  { limbs: self.limbs[:count].to_owned(), }
}

///|
fn RnsBase::map(
  self : RnsBase,
  a : RnsPoly,
  f : (@ntt.Ring, @ntt.Poly) -> @ntt.Poly,
) -> RnsPoly {
  { limbs: self.rings.mapi((i, ring) => f(ring, a.limbs[i])), }
}

///|
fn RnsBase::zip(
  self : RnsBase,
  a : RnsPoly,
  b : RnsPoly,
  f : (@ntt.Ring, @ntt.Poly, @ntt.Poly) -> @ntt.Poly,
) -> RnsPoly {
  { limbs: self.rings.mapi((i, ring) => f(ring, a.limbs[i], b.limbs[i])), }
}

///|
pub fn RnsBase::add(self : RnsBase, a : RnsPoly, b : RnsPoly) -> RnsPoly {
  self.zip(a, b, (ring, x, y) => ring.add(x, y))
}

///|
pub fn RnsBase::sub(self : RnsBase, a : RnsPoly, b : RnsPoly) -> RnsPoly {
  self.zip(a, b, (ring, x, y) => ring.sub(x, y))
}

///|
pub fn RnsBase::neg(self : RnsBase, a : RnsPoly) -> RnsPoly {
  self.map(a, (ring, x) => ring.neg(x))
}

///|
/// Entry-wise product; for NTT values this is multiplication in the ring.
pub fn RnsBase::pointwise(self : RnsBase, a : RnsPoly, b : RnsPoly) -> RnsPoly {
  self.zip(a, b, (ring, x, y) => ring.pointwise(x, y))
}

///|
/// Coefficients to NTT values.
pub fn RnsBase::forward(self : RnsBase, a : RnsPoly) -> RnsPoly {
  self.map(a, (ring, x) => ring.forward(x))
}

///|
/// NTT values to coefficients.
pub fn RnsBase::inverse(self : RnsBase, a : RnsPoly) -> RnsPoly {
  self.map(a, (ring, x) => ring.inverse(x))
}

///|
/// Replace x with x^exponent in coefficient form; see `@ntt.Ring::substitute`.
pub fn RnsBase::substitute(
  self : RnsBase,
  a : RnsPoly,
  exponent : Int32,
) -> RnsPoly {
  self.map(a, (ring, x) => ring.substitute(x, exponent))
}

///|
/// Embed a polynomial with small signed coefficients.
pub fn RnsBase::from_signed(
  self : RnsBase,
  values : FixedArray[Int32],
) -> RnsPoly raise RnsError {
  let limbs = []
  for ring in self.rings {
    limbs.push(ring.from_signed(values)) catch {
      e => raise Ring(e)
    }
  }
  { limbs, }
}

///|
/// Reduce arbitrary integers, which may be negative. Inverse of `compose` up to
/// multiples of Q.
pub fn RnsBase::decompose(
  self : RnsBase,
  values : FixedArray[@bigint.BigInt],
) -> RnsPoly raise RnsError {
  let limbs = []
  for ring in self.rings {
    let q = @bigint.BigInt::from_uint64(ring.modulus().value())
    let residues = values.map(x => {
      let r = x % q
      (if r < 0N { r + q } else { r }).to_uint64()
    })
    limbs.push(ring.from_residues(residues)) catch {
      e => raise Ring(e)
    }
  }
  { limbs, }
}

///|
/// Coefficients as integers in [0, Q), by the Chinese remainder theorem.
pub fn RnsBase::compose(
  self : RnsBase,
  a : RnsPoly,
) -> FixedArray[@bigint.BigInt] {
  let digits = self.rings.mapi((i, ring) => {
    ring.scale(a.limbs[i], self.inv_cofactors[i]).to_residues()
  })
  FixedArray::makei(self.degree(), j => {
    let mut sum = @bigint.BigInt::from_int(0)
    for i, digit in digits {
      sum = sum + @bigint.BigInt::from_uint64(digit[j]) * self.cofactors[i]
    }
    while sum >= self.product {
      sum = sum - self.product
    }
    sum
  })
}

///|
/// Divide by the last prime p and round to nearest, giving coefficients
/// modulo Q / p. The input must be in coefficient form.
pub fn RnsBase::divide_round_last(
  self : RnsBase,
  a : RnsPoly,
) -> RnsPoly raise RnsError {
  let last = self.rings.length() - 1
  if last == 0 {
    raise EmptyBase
  }
  let p = self.rings[last].modulus().value()
  let half = p >> 1
  // round(x / p) = (x + half - ((x + half) mod p)) / p
  let shifted = self.rings[last].add_scalar(a.limbs[last], half)
  let limbs = []
  for i in 0..<last {
    let ring = self.rings[i]
    let m = ring.modulus()
    let inverse = m.inv(m.reduce(p)) catch { _ => raise DuplicatePrime(p) }
    let numerator = ring.sub(
      ring.add_scalar(a.limbs[i], half),
      ring.convert(shifted),
    )
    limbs.push(ring.scale(numerator, inverse))
  }
  { limbs, }
}
