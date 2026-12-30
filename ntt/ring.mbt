///|
/// The ring Z_q[x]/(x^n + 1) for one prime q.
///
/// Every backend computes identical results; only the arithmetic differs.
#cfg(target="native")
struct Ring {
  degree : Int32
  modulus : @modarith.Modulus
  engine : ReferenceRing
}

///|
#cfg(not(target="native"))
struct Ring {
  degree : Int32
  modulus : @modarith.Modulus
  engine : FloatTables
}

///|
/// n residues modulo q, either coefficients or NTT values. The caller tracks
/// which, and which `Ring` they belong to.
#cfg(target="native")
struct Poly {
  data : FixedArray[UInt64]
}

///|
/// Entries are integers in [0, q).
#cfg(not(target="native"))
struct Poly {
  data : FixedArray[Double]
}

///|
/// `degree` must be a power of two from 2 to 32768 and `modulus` a prime of
/// at most 50 bits that is 1 modulo `2 * degree`.
#cfg(target="native")
pub fn Ring::new(degree : Int32, modulus : UInt64) -> Ring raise RingError {
  let engine = ReferenceRing::new(degree, modulus)
  { degree, modulus: engine.modulus, engine, }
}

///|
#cfg(not(target="native"))
pub fn Ring::new(degree : Int32, modulus : UInt64) -> Ring raise RingError {
  let tables = Tables::new(degree, modulus)
  { degree, modulus: tables.modulus, engine: FloatTables::new(tables), }
}

///|
pub fn Ring::degree(self : Ring) -> Int32 {
  self.degree
}

///|
pub fn Ring::modulus(self : Ring) -> @modarith.Modulus {
  self.modulus
}

///|
#cfg(target="native")
fn native_word(x : UInt64) -> UInt64 {
  x
}

///|
#cfg(not(target="native"))
fn native_word(x : UInt64) -> Double {
  x.to_double()
}

///|
/// Build a polynomial from reduced residues.
pub fn Ring::from_residues(
  self : Ring,
  residues : FixedArray[UInt64],
) -> Poly raise RingError {
  if residues.length() != self.degree {
    raise LengthMismatch(expected=self.degree, actual=residues.length())
  }
  let q = self.modulus.value()
  for i = 0; i < residues.length(); i = i + 1 {
    if residues[i] >= q {
      raise CoefficientOutOfRange(index=i, value=residues[i])
    }
  }
  { data: residues.map(native_word), }
}

///|
#cfg(target="native")
pub fn Poly::to_residues(self : Poly) -> FixedArray[UInt64] {
  self.data.copy()
}

///|
#cfg(not(target="native"))
pub fn Poly::to_residues(self : Poly) -> FixedArray[UInt64] {
  self.data.map(x => x.to_uint64())
}

///|
#cfg(target="native")
pub fn Poly::is_zero(self : Poly) -> Bool {
  self.data.iter().all(x => x == 0)
}

///|
#cfg(not(target="native"))
pub fn Poly::is_zero(self : Poly) -> Bool {
  self.data.iter().all(x => x == 0.0)
}

///|
/// Coefficients to NTT values, in SEAL's order.
pub fn Ring::forward(self : Ring, a : Poly) -> Poly {
  let data = a.data.copy()
  self.engine.forward(data)
  { data, }
}

///|
/// NTT values to coefficients.
pub fn Ring::inverse(self : Ring, a : Poly) -> Poly {
  let data = a.data.copy()
  self.engine.inverse(data)
  { data, }
}

///|
#cfg(target="native")
pub fn Ring::add(self : Ring, a : Poly, b : Poly) -> Poly {
  let m = self.modulus
  let x = a.data
  let y = b.data
  { data: FixedArray::makei(self.degree, i => m.add(x[i], y[i])), }
}

///|
#cfg(not(target="native"))
pub fn Ring::add(self : Ring, a : Poly, b : Poly) -> Poly {
  let q = self.engine.modulus.q
  let x = a.data
  let y = b.data
  {
    data: FixedArray::makei(self.degree, i => {
      let s = x[i] + y[i]
      if s >= q {
        s - q
      } else {
        s
      }
    }),
  }
}

///|
#cfg(target="native")
pub fn Ring::sub(self : Ring, a : Poly, b : Poly) -> Poly {
  let m = self.modulus
  let x = a.data
  let y = b.data
  { data: FixedArray::makei(self.degree, i => m.sub(x[i], y[i])), }
}

///|
#cfg(not(target="native"))
pub fn Ring::sub(self : Ring, a : Poly, b : Poly) -> Poly {
  let m = self.engine.modulus
  let x = a.data
  let y = b.data
  { data: FixedArray::makei(self.degree, i => m.canonical(x[i] - y[i])), }
}

///|
#cfg(target="native")
pub fn Ring::neg(self : Ring, a : Poly) -> Poly {
  let m = self.modulus
  { data: a.data.map(x => m.neg(x)), }
}

///|
#cfg(not(target="native"))
pub fn Ring::neg(self : Ring, a : Poly) -> Poly {
  let q = self.engine.modulus.q
  { data: a.data.map(x => if x == 0.0 { 0.0 } else { q - x }), }
}

///|
/// Entry-wise product; for NTT values this is multiplication in the ring.
#cfg(target="native")
pub fn Ring::pointwise(self : Ring, a : Poly, b : Poly) -> Poly {
  let m = self.modulus
  let x = a.data
  let y = b.data
  { data: FixedArray::makei(self.degree, i => m.mul(x[i], y[i])), }
}

///|
#cfg(not(target="native"))
pub fn Ring::pointwise(self : Ring, a : Poly, b : Poly) -> Poly {
  let m = self.engine.modulus
  let x = a.data
  let y = b.data
  {
    data: FixedArray::makei(self.degree, i => {
      m.canonical(m.mul_lazy(x[i], y[i], y[i] * m.q_inv))
    }),
  }
}

///|
/// Multiply every entry by a scalar, which is reduced first.
#cfg(target="native")
pub fn Ring::scale(self : Ring, a : Poly, scalar : UInt64) -> Poly {
  let q = self.modulus.value()
  let w = self.modulus.reduce(scalar)
  let w_shoup = shoup_constant(w, q)
  { data: a.data.map(x => mul_shoup(x, w, w_shoup, q)), }
}

///|
#cfg(not(target="native"))
pub fn Ring::scale(self : Ring, a : Poly, scalar : UInt64) -> Poly {
  let m = self.engine.modulus
  let w = self.modulus.reduce(scalar).to_double()
  let w_over_q = w / m.q
  { data: a.data.map(x => m.canonical(m.mul_lazy(x, w, w_over_q))), }
}

///|
/// Product of two coefficient-form polynomials, in coefficient form.
pub fn Ring::mul(self : Ring, a : Poly, b : Poly) -> Poly {
  self.inverse(self.pointwise(self.forward(a), self.forward(b)))
}

///|
/// Add a scalar, which is reduced first, to every entry.
#cfg(target="native")
pub fn Ring::add_scalar(self : Ring, a : Poly, scalar : UInt64) -> Poly {
  let m = self.modulus
  let c = m.reduce(scalar)
  { data: a.data.map(x => m.add(x, c)), }
}

///|
#cfg(not(target="native"))
pub fn Ring::add_scalar(self : Ring, a : Poly, scalar : UInt64) -> Poly {
  let q = self.engine.modulus.q
  let c = self.modulus.reduce(scalar).to_double()
  {
    data: a.data.map(x => {
      let s = x + c
      if s >= q {
        s - q
      } else {
        s
      }
    }),
  }
}

///|
/// Reduce the entries of a polynomial from another ring modulo this prime.
#cfg(target="native")
pub fn Ring::convert(self : Ring, a : Poly) -> Poly {
  let m = self.modulus
  { data: a.data.map(x => m.reduce(x)), }
}

///|
#cfg(not(target="native"))
pub fn Ring::convert(self : Ring, a : Poly) -> Poly {
  let m = self.engine.modulus
  // k may be off by one, so correct on both sides.
  {
    data: a.data.map(x => {
      let r = x - (x * m.q_inv).floor() * m.q
      if r < 0.0 {
        r + m.q
      } else if r >= m.q {
        r - m.q
      } else {
        r
      }
    }),
  }
}

///|
/// Residues of signed integers whose magnitude is below the modulus.
pub fn Ring::from_signed(
  self : Ring,
  values : FixedArray[Int32],
) -> Poly raise RingError {
  let q = self.modulus.value()
  self.from_residues(
    values.map(v => if v < 0 { q - (-v).to_uint64() } else { v.to_uint64() }),
  )
}

///|
/// Replace x with x^exponent in a polynomial in coefficient form. The exponent
/// must be odd and between 1 and 2n - 1.
pub fn Ring::substitute(self : Ring, a : Poly, exponent : Int32) -> Poly {
  let n = self.degree
  let negated = self.neg(a).data
  let data = a.data.copy()
  // The term a_i * x^i moves to x^(i * exponent), and x^n = -1.
  let mut target = 0
  for i = 0; i < n; i = i + 1 {
    if target < n {
      data[target] = a.data[i]
    } else {
      data[target - n] = negated[i]
    }
    target = (target + exponent) & (2 * n - 1)
  }
  { data, }
}
