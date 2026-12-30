///|
/// Exact modular multiplication in double precision, for backends whose
/// 64-bit integer multiplication is slow (BigInt on js, split 32-bit
/// multiplications on wasm-gc).
///
/// A product p = x * w of two 50-bit integers does not fit a Double, but the
/// rounded product plus its rounding error does represent it exactly
/// (Dekker's product). With k close to x * w / q, both x * w and k * q are held
/// that way, and their difference is a small integer that is computed exactly.
///
/// This relies on every operation being rounded separately. A C compiler may
/// fuse a multiplication and an addition, so native never uses this file.
#cfg(not(target="native"))
priv struct FloatModulus {
  q : Double
  /// Upper and lower halves of q, for Dekker's product.
  q_hi : Double
  q_lo : Double
  /// 1 / q, rounded.
  q_inv : Double
}

///|
#cfg(not(target="native"))
const SPLITTER : Double = 134217729.0 // 2^27 + 1

///|
/// 1.5 * 2^52: adding and subtracting it rounds |x| < 2^51 to an integer.
#cfg(not(target="native"))
const ROUNDER : Double = 6755399441055744.0

///|
#cfg(not(target="native"))
#inline
fn upper_half(x : Double) -> Double {
  let c = SPLITTER * x
  c - (c - x)
}

///|
#cfg(not(target="native"))
fn FloatModulus::new(q : Double) -> FloatModulus {
  let q_hi = upper_half(q)
  { q, q_hi, q_lo: q - q_hi, q_inv: 1.0 / q, }
}

///|
/// An integer congruent to x * w modulo q, with magnitude below q.
///
/// `w_over_q` is w / q rounded. Requires integers |x| < 2^51 and 0 <= w < q.
#cfg(not(target="native"))
#inline
fn FloatModulus::mul_lazy(
  self : FloatModulus,
  x : Double,
  w : Double,
  w_over_q : Double,
) -> Double {
  let k = x * w_over_q + ROUNDER - ROUNDER
  let p = x * w
  let x_hi = upper_half(x)
  let x_lo = x - x_hi
  let w_hi = upper_half(w)
  let w_lo = w - w_hi
  let p_err = x_lo * w_lo - (p - x_hi * w_hi - x_lo * w_hi - x_hi * w_lo)
  let r = k * self.q
  let k_hi = upper_half(k)
  let k_lo = k - k_hi
  let r_err = k_lo * self.q_lo -
    (r - k_hi * self.q_hi - k_lo * self.q_hi - k_hi * self.q_lo)
  p - r + (p_err - r_err)
}

///|
/// Bring an integer |x| < 2^52 into roughly [-q/2, q/2].
#cfg(not(target="native"))
#inline
fn FloatModulus::reduce_lazy(self : FloatModulus, x : Double) -> Double {
  x - (x * self.q_inv + ROUNDER - ROUNDER) * self.q
}

///|
/// Map an integer in (-q, q) to [0, q).
#cfg(not(target="native"))
#inline
fn FloatModulus::canonical(self : FloatModulus, x : Double) -> Double {
  if x < 0.0 {
    x + self.q
  } else {
    x
  }
}

///|
#cfg(not(target="native"))
priv struct FloatTables {
  modulus : FloatModulus
  roots : FixedArray[Double]
  roots_over_q : FixedArray[Double]
  inv_roots : FixedArray[Double]
  inv_roots_over_q : FixedArray[Double]
  inv_degree : Double
}

///|
#cfg(not(target="native"))
fn FloatTables::new(t : Tables) -> FloatTables {
  let q = t.modulus.value().to_double()
  let roots = t.roots.map(w => w.to_double())
  let inv_roots = t.inv_roots.map(w => w.to_double())
  {
    modulus: FloatModulus::new(q),
    roots,
    roots_over_q: roots.map(w => w / q),
    inv_roots,
    inv_roots_over_q: inv_roots.map(w => w / q),
    inv_degree: t.inv_degree.to_double(),
  }
}

///|
#cfg(not(target="native"))
fn FloatTables::forward(self : FloatTables, a : FixedArray[Double]) -> Unit {
  let m = self.modulus
  let n = a.length()
  let mut half = n / 2
  let mut blocks = 1
  while blocks < n {
    for i = 0; i < blocks; i = i + 1 {
      let start = 2 * i * half
      let w = self.roots[blocks + i]
      let w_over_q = self.roots_over_q[blocks + i]
      for j = start; j < start + half; j = j + 1 {
        // Reducing u keeps every value below 1.6q for all supported moduli.
        let u = m.reduce_lazy(a[j])
        let v = m.mul_lazy(a[j + half], w, w_over_q)
        a[j] = u + v
        a[j + half] = u - v
      }
    }
    blocks = blocks * 2
    half = half / 2
  }
  for i = 0; i < n; i = i + 1 {
    a[i] = m.canonical(m.reduce_lazy(a[i]))
  }
}

///|
#cfg(not(target="native"))
fn FloatTables::inverse(self : FloatTables, a : FixedArray[Double]) -> Unit {
  let m = self.modulus
  let n = a.length()
  let mut half = 1
  let mut blocks = n / 2
  while blocks > 0 {
    for i = 0; i < blocks; i = i + 1 {
      let start = 2 * i * half
      let w = self.inv_roots[blocks + i]
      let w_over_q = self.inv_roots_over_q[blocks + i]
      for j = start; j < start + half; j = j + 1 {
        let u = a[j]
        let v = a[j + half]
        a[j] = m.reduce_lazy(u + v)
        a[j + half] = m.mul_lazy(u - v, w, w_over_q)
      }
    }
    blocks = blocks / 2
    half = half * 2
  }
  let scale = self.inv_degree
  let scale_over_q = scale / m.q
  for i = 0; i < n; i = i + 1 {
    a[i] = m.canonical(m.mul_lazy(a[i], scale, scale_over_q))
  }
}
