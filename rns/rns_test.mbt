///|
let primes : Array[UInt64] = [0x7fffffd8001, 0xfffffffc001, 0xffffee001, 65537]

///|
fn random_poly(
  rng : @splitmix.RandomState,
  base : @rns.RnsBase,
) -> @rns.RnsPoly {
  let limbs = []
  for i in 0..<base.size() {
    let ring = base.ring(i)
    let q = ring.modulus().value()
    let residues = FixedArray::makei(base.degree(), _ => {
      let r = rng.next_uint64()
      match r % 5 {
        0 => q - 1
        1 => 0
        _ => r % q
      }
    })
    limbs.push(ring.from_residues(residues) catch { _ => abort("unreachable") })
  }
  @rns.RnsPoly::from_limbs(limbs)
}

///|
test "composition inverts reduction" {
  let rng = @splitmix.RandomState(seed=30)
  let base = @rns.RnsBase::new(16, primes)
  for _ in 0..<50 {
    let a = random_poly(rng, base)
    let values = base.compose(a)
    for i, q in primes {
      let residues = a.limb(i).to_residues()
      for j, x in values {
        assert_true(x >= 0N && x < base.product())
        assert_eq((x % @bigint.BigInt::from_uint64(q)).to_uint64(), residues[j])
      }
    }
  }
}

///|
test "division by the last prime rounds to nearest" {
  let rng = @splitmix.RandomState(seed=31)
  let base = @rns.RnsBase::new(16, primes)
  let smaller = base.drop_last()
  let p = @bigint.BigInt::from_uint64(65537)
  for _ in 0..<50 {
    let a = random_poly(rng, base)
    let actual = smaller.compose(base.divide_round_last(a))
    for j, x in base.compose(a) {
      // p is odd, so ties cannot occur.
      let expected = (x + p / 2N) / p % smaller.product()
      assert_eq(actual[j], expected)
    }
  }
}

///|
test "arithmetic matches integers modulo Q" {
  let rng = @splitmix.RandomState(seed=32)
  let base = @rns.RnsBase::new(16, primes)
  let q = base.product()
  let a = random_poly(rng, base)
  let b = random_poly(rng, base)
  let x = base.compose(a)
  let y = base.compose(b)
  let sum = base.compose(base.add(a, b))
  let difference = base.compose(base.sub(a, b))
  let negated = base.compose(base.neg(a))
  let product = base.compose(
    base.inverse(base.pointwise(base.forward(a), base.forward(b))),
  )
  for k in 0..<16 {
    assert_eq(sum[k], (x[k] + y[k]) % q)
    assert_eq(difference[k], (x[k] + q - y[k]) % q)
    assert_eq(negated[k], (q - x[k]) % q)
    let mut expected = 0N
    for i in 0..<16 {
      let j = (k + 16 - i) % 16
      let term = x[i] * y[j]
      expected = if i <= k { expected + term } else { expected - term }
    }
    assert_eq(product[k], (expected % q + q) % q)
  }
  let signed = base.compose(base.from_signed(FixedArray::makei(16, i => i - 8)))
  for i in 0..<16 {
    assert_eq((signed[i] + 8N) % q, @bigint.BigInt::from_int(i))
  }
}

///|
test "invalid bases are rejected" {
  let error = list => {
    try {
      ignore(@rns.RnsBase::new(16, list))
      None
    } catch {
      e => Some(e)
    }
  }
  assert_eq(error([]), Some(@rns.RnsError::EmptyBase))
  assert_eq(error([65537, 97, 65537]), Some(DuplicatePrime(65537)))
  assert_eq(error([65537, 91]), Some(Ring(UnsupportedModulus(91))))
}
