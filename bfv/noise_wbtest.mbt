///|
/// Omitting an error polynomial would break security without affecting any
/// decryption, so these tests look at the errors themselves.
fn assert_error_distribution(
  base : @rns.RnsBase,
  poly : @rns.RnsPoly,
) -> Unit raise {
  let q = base.product()
  let mut sum = 0
  let mut squares = 0
  for x in base.compose(poly) {
    let centered = if x > q / 2N { x - q } else { x }
    assert_true(centered >= -21N && centered <= 21N)
    let e = centered.to_int()
    sum = sum + e
    squares = squares + e * e
  }
  // Variance 10.5, checked to within ten percent for 4096 coefficients.
  let n = base.degree()
  assert_true(sum.abs() < n / 2)
  assert_true(squares * 10 > n * 94 && squares * 10 < n * 116)
}

///|
fn test_context() -> @params.Context raise {
  @params.Context::new(@params.Params::seal_default(4096))
}

///|
test "secret key is ternary and balanced" {
  let context = test_context()
  let source = @sample.RandomSource::insecure_seeded_for_testing(50)
  let base = context.key_base()
  let q = base.product()
  let counts = FixedArray::make(3, 0)
  let key = SecretKey::generate(context, source)
  for x in base.compose(base.inverse(key.s)) {
    let centered = if x > q / 2N { x - q } else { x }
    assert_true(centered >= -1N && centered <= 1N)
    let i = centered.to_int() + 1
    counts[i] = counts[i] + 1
  }
  for c in counts {
    assert_true((c - 1365).abs() < 200)
  }
}

///|
test "public key hides the secret behind a fresh error" {
  let context = test_context()
  let source = @sample.RandomSource::insecure_seeded_for_testing(51)
  let base = context.key_base()
  let key = SecretKey::generate(context, source)
  let first = PublicKey::generate(context, key, source)
  let second = PublicKey::generate(context, key, source)
  for public_key in [first, second] {
    let sum = base.add(public_key.b, base.pointwise(public_key.a, key.s))
    assert_error_distribution(base, base.inverse(sum))
  }
  assert_true(first.a.limb(0).to_residues() != second.a.limb(0).to_residues())
}

///|
test "encryption adds an error to both polynomials" {
  let context = test_context()
  let source = @sample.RandomSource::insecure_seeded_for_testing(52)
  let base = context.key_base()
  // With an all-zero public key only the errors remain.
  let zero = embed(base, FixedArray::make(base.degree(), 0))
  let public_key = { id: context.key_id(), b: zero, a: zero, }
  let errors = encrypt_zero(context, public_key, source)
  for error in errors {
    assert_error_distribution(base, error)
  }
  assert_true(
    errors[0].limb(0).to_residues() != errors[1].limb(0).to_residues(),
  )
}

///|
test "each relinearization key hides s^2 behind a fresh error" {
  let context = test_context()
  let source = @sample.RandomSource::insecure_seeded_for_testing(53)
  let base = context.key_base()
  let key = SecretKey::generate(context, source)
  let relin_keys = RelinKeys::generate(context, key, source)
  let parts = relin_keys.key.parts
  assert_eq(parts.length(), 2)
  let square = base.pointwise(key.s, key.s)
  let special = base.ring(2).modulus().value()
  for j, part in parts {
    // b + a*s is P * s^2 modulo prime j, and zero modulo the others, minus e.
    let sum = base.add(part.0, base.pointwise(part.1, key.s))
    let limbs = Array::makei(3, i => {
      let ring = base.ring(i)
      if i == j {
        ring.sub(sum.limb(i), ring.scale(square.limb(i), special))
      } else {
        sum.limb(i)
      }
    })
    assert_error_distribution(
      base,
      base.inverse(@rns.RnsPoly::from_limbs(limbs)),
    )
  }
}
