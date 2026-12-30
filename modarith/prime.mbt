///|
/// These bases make Miller-Rabin deterministic for every 64-bit integer.
let witnesses : FixedArray[UInt64] = [
  2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37,
]

///|
/// Exact primality test for values within the supported modulus range.
/// Larger values raise `InvalidModulus`.
pub fn is_prime(n : UInt64) -> Bool raise ModError {
  if n < 2UL {
    return false
  }
  for p in witnesses {
    if n % p == 0UL {
      return n == p
    }
  }
  let m = Modulus::new(n)
  let s = (n - 1UL).ctz()
  let d = (n - 1UL) >> s
  for a in witnesses {
    let mut x = m.pow(a, d)
    if x == 1UL || x == n - 1UL {
      continue
    }
    let mut composite = true
    for i = 1; i < s; i = i + 1 {
      x = m.mul(x, x)
      if x == n - 1UL {
        composite = false
        break
      }
    }
    if composite {
      return false
    }
  }
  true
}

///|
/// The `count` largest primes with exactly `bits` bits that are congruent to
/// 1 modulo `factor`, in descending order. This is SEAL's search order, so the
/// same request yields the same primes.
pub fn find_primes(
  factor : UInt64,
  bits : Int32,
  count : Int32,
) -> Array[UInt64] raise ModError {
  let failure = PrimeSearchFailed(factor~, bits~, count~)
  if factor == 0UL || bits < 2 || bits > MAX_MODULUS_BITS || count < 0 {
    raise failure
  }
  let found = []
  let lower = 1UL << (bits - 1)
  let mut candidate = ((1UL << bits) - 1UL) / factor * factor + 1UL
  while found.length() < count {
    if candidate <= lower {
      raise failure
    }
    if candidate >> bits == 0UL && is_prime(candidate) {
      found.push(candidate)
    }
    if candidate <= factor {
      raise failure
    }
    candidate = candidate - factor
  }
  found
}

///|
/// The numerically smallest primitive root of unity of the given order.
/// `order` must be a power of two and at least 2, and the modulus prime.
pub fn Modulus::minimal_root(
  self : Modulus,
  order : UInt64,
) -> UInt64 raise ModError {
  let q = self.value
  let failure = NoRootOfUnity(order~, modulus=q)
  if order < 2UL ||
    (order & (order - 1UL)) != 0UL ||
    (q - 1UL) % order != 0UL ||
    !is_prime(q) {
    raise failure
  }
  let cofactor = (q - 1UL) / order
  // Half of all bases are non-residues, and each of those gives a root.
  let mut root = 0UL
  for base = 2UL; base < q; base = base + 1UL {
    let r = self.pow(base, cofactor)
    if self.pow(r, order >> 1) == q - 1UL {
      root = r
      break
    }
  }
  if root == 0UL {
    raise failure
  }
  // The primitive roots are exactly the odd powers of any one of them.
  let step = self.mul(root, root)
  let mut best = root
  let mut current = root
  for i = 1UL; i < order >> 1; i = i + 1UL {
    current = self.mul(current, step)
    if current < best {
      best = current
    }
  }
  best
}
