///|
priv struct Keys {
  context : @params.Context
  secret_key : @bfv.SecretKey
  public_key : @bfv.PublicKey
  source : @sample.RandomSource
}

///|
fn Keys::new(t : UInt64, seed : UInt64) -> Keys raise {
  let primes = @modarith.find_primes(64, 45, 3)
  let context = @params.Context::new(
    @params.Params::insecure_for_testing(32, primes, t),
  )
  let source = seeded(seed)
  let secret_key = @bfv.SecretKey::generate(context, source)
  let public_key = @bfv.PublicKey::generate(context, secret_key, source)
  { context, secret_key, public_key, source, }
}

///|
fn Keys::encrypt(
  self : Keys,
  message : @bfv.Plaintext,
) -> @bfv.Ciphertext raise @bfv.BfvError {
  @bfv.encrypt(self.context, self.public_key, message, self.source)
}

///|
test "plaintext products are negacyclic products modulo t" {
  // No batching here, so t may be even or as long as 32 bits.
  let rng = @splitmix.RandomState(seed=70)
  for t in ([2, 256, 1000, 0xffffffff] : Array[UInt64]) {
    let keys = Keys::new(t, 70)
    let m = @modarith.Modulus::new(t)
    for round in 0..<20 {
      let x = random_plaintext(rng, keys.context)
      // Monomials, including negative ones, are a special case in SEAL.
      let y = if round % 4 == 0 {
        let coeffs = Array::make(32, 0UL)
        coeffs[round] = t - 1
        @bfv.Plaintext::from_coeffs(keys.context, coeffs)
      } else {
        random_plaintext(rng, keys.context)
      }
      let a = x.coeffs()
      let b = y.coeffs()
      let expected = Array::make(32, 0UL)
      for i in 0..<32 {
        for j in 0..<32 {
          let p = m.mul(a[i], b[j])
          let k = (i + j) % 32
          expected[k] = if i + j < 32 {
            m.add(expected[k], p)
          } else {
            m.sub(expected[k], p)
          }
        }
      }
      let product = @bfv.mul_plain(keys.context, keys.encrypt(x), y)
      let decrypted = @bfv.decrypt(keys.context, keys.secret_key, product)
      assert_eq(decrypted.coeffs().iter().to_array(), expected)
    }
  }
}

///|
test "results that reveal the message are refused" {
  let keys = Keys::new(257, 71)
  let context = keys.context
  let message = @bfv.Plaintext::from_coeffs(context, [7])
  let zero = @bfv.Plaintext::from_coeffs(context, [])
  let a = keys.encrypt(message)
  let transparent : @bfv.BfvError? = Some(TransparentResult)
  assert_eq(
    error_of(() => ignore(@bfv.mul_plain(context, a, zero))),
    transparent,
  )
  assert_eq(error_of(() => ignore(@bfv.sub(context, a, a))), transparent)
  assert_eq(
    error_of(() => ignore(@bfv.add(context, a, @bfv.negate(context, a)))),
    transparent,
  )
  // Two different encryptions of the same message are fine.
  let difference = @bfv.sub(context, a, keys.encrypt(message))
  assert_true(@bfv.decrypt(context, keys.secret_key, difference) == zero)
}

///|
test "operations reject foreign ciphertexts and plaintexts" {
  let keys = Keys::new(257, 72)
  let other = Keys::new(65537, 72)
  let context = keys.context
  let message = @bfv.Plaintext::from_coeffs(context, [7])
  let a = keys.encrypt(message)
  let foreign = other.encrypt(message)
  let mismatch : @bfv.BfvError? = Some(ParameterMismatch)
  let cases : Array[() -> Unit raise @bfv.BfvError] = [
    () => ignore(@bfv.add(context, a, foreign)),
    () => ignore(@bfv.add(context, foreign, a)),
    () => ignore(@bfv.sub(context, a, foreign)),
    () => ignore(@bfv.sub(context, foreign, a)),
    () => ignore(@bfv.negate(context, foreign)),
    () => ignore(@bfv.add_plain(context, foreign, message)),
    () => ignore(@bfv.sub_plain(context, foreign, message)),
    () => ignore(@bfv.mul_plain(context, foreign, message)),
  ]
  for case in cases {
    assert_eq(error_of(case), mismatch)
  }
  let large = @bfv.Plaintext::from_coeffs(other.context, [0, 0, 257])
  let out_of_range : @bfv.BfvError? = Some(
    PlaintextOutOfRange(index=2, value=257),
  )
  assert_eq(
    error_of(() => ignore(@bfv.add_plain(context, a, large))),
    out_of_range,
  )
  assert_eq(
    error_of(() => ignore(@bfv.mul_plain(context, a, large))),
    out_of_range,
  )
}
