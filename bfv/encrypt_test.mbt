///|
fn seeded(seed : UInt64) -> @sample.RandomSource {
  @sample.RandomSource::insecure_seeded_for_testing(seed)
}

///|
fn random_plaintext(
  rng : @splitmix.RandomState,
  context : @params.Context,
) -> @bfv.Plaintext raise {
  let t = context.params().plain_modulus()
  @bfv.Plaintext::from_coeffs(
    context,
    Array::makei(context.params().degree(), _ => {
      let r = rng.next_uint64()
      if r % 4 == 0 {
        t - 1
      } else {
        r % t
      }
    }),
  )
}

///|
fn error_of(f : () -> Unit raise @bfv.BfvError) -> @bfv.BfvError? {
  try {
    f()
    None
  } catch {
    e => Some(e)
  }
}

///|
test "decryption recovers random messages" {
  let rng = @splitmix.RandomState(seed=40)
  let source = seeded(40)
  let primes = @modarith.find_primes(128, 40, 3)
  // Even, small prime, batching prime and the longest supported moduli.
  for t in ([2, 256, 257, 1032193, 0xffffffff] : Array[UInt64]) {
    let context = @params.Context::new(
      @params.Params::insecure_for_testing(64, primes, t),
    )
    for _ in 0..<5 {
      let secret_key = @bfv.SecretKey::generate(context, source)
      let public_key = @bfv.PublicKey::generate(context, secret_key, source)
      for _ in 0..<20 {
        let message = random_plaintext(rng, context)
        let encrypted = @bfv.encrypt(context, public_key, message, source)
        assert_eq(encrypted.size(), 2)
        assert_true(@bfv.decrypt(context, secret_key, encrypted) == message)
      }
    }
  }
}

///|
test "default parameters have SEAL's fresh noise budget" {
  // `seal_tool fresh-noise` reports 44..45 and 146..146 over 200 encryptions.
  // One bit of slack covers rarer values of the largest noise coefficient.
  let rng = @splitmix.RandomState(seed=41)
  let source = seeded(41)
  for case in [(4096, 43, 46), (8192, 145, 147)] {
    let (degree, low, high) = case
    let context = @params.Context::new(@params.Params::seal_default(degree))
    let secret_key = @bfv.SecretKey::generate(context, source)
    let public_key = @bfv.PublicKey::generate(context, secret_key, source)
    for _ in 0..<4 {
      let message = random_plaintext(rng, context)
      let encrypted = @bfv.encrypt(context, public_key, message, source)
      let budget = @bfv.noise_budget(context, secret_key, encrypted)
      assert_true(budget >= low && budget <= high)
      assert_true(@bfv.decrypt(context, secret_key, encrypted) == message)
    }
  }
}

///|
test "a wrong secret key is an error, not a wrong message" {
  let source = seeded(42)
  let context = @params.Context::new(@params.Params::seal_default(4096))
  let secret_key = @bfv.SecretKey::generate(context, source)
  let other_key = @bfv.SecretKey::generate(context, source)
  let public_key = @bfv.PublicKey::generate(context, secret_key, source)
  let message = @bfv.Plaintext::from_coeffs(context, [1, 2, 3])
  let encrypted = @bfv.encrypt(context, public_key, message, source)
  assert_eq(@bfv.noise_budget(context, other_key, encrypted), 0)
  assert_eq(
    error_of(() => ignore(@bfv.decrypt(context, other_key, encrypted))),
    Some(NoiseBudgetExhausted),
  )
}

///|
test "exhausted noise is an error" {
  // q/t is about 2^4 here, below the noise of a fresh encryption.
  let primes = @modarith.find_primes(128, 20, 2)
  let context = @params.Context::new(
    @params.Params::insecure_for_testing(64, primes, 65537),
  )
  let source = seeded(43)
  let secret_key = @bfv.SecretKey::generate(context, source)
  let public_key = @bfv.PublicKey::generate(context, secret_key, source)
  let message = @bfv.Plaintext::from_coeffs(context, [5])
  let encrypted = @bfv.encrypt(context, public_key, message, source)
  assert_eq(
    error_of(() => ignore(@bfv.decrypt(context, secret_key, encrypted))),
    Some(NoiseBudgetExhausted),
  )
}

///|
test "objects from other parameters are rejected" {
  let primes = @modarith.find_primes(128, 40, 3)
  let make = t => {
    @params.Context::new(@params.Params::insecure_for_testing(64, primes, t))
  }
  let context = make(257)
  // Same ring and primes; only the plaintext modulus differs.
  let other = make(65537)
  let source = seeded(44)
  let secret_key = @bfv.SecretKey::generate(context, source)
  let public_key = @bfv.PublicKey::generate(context, secret_key, source)
  let message = @bfv.Plaintext::from_coeffs(context, [1])
  let encrypted = @bfv.encrypt(context, public_key, message, source)
  let foreign_secret = @bfv.SecretKey::generate(other, source)
  let mismatch : @bfv.BfvError? = Some(ParameterMismatch)
  assert_eq(
    error_of(() => ignore(@bfv.PublicKey::generate(other, secret_key, source))),
    mismatch,
  )
  assert_eq(
    error_of(() => ignore(@bfv.encrypt(other, public_key, message, source))),
    mismatch,
  )
  assert_eq(
    error_of(() => ignore(@bfv.decrypt(context, foreign_secret, encrypted))),
    mismatch,
  )
  assert_eq(
    error_of(() => ignore(@bfv.decrypt(other, foreign_secret, encrypted))),
    mismatch,
  )
  // A plaintext made for a larger modulus is out of range for a smaller one.
  let large = @bfv.Plaintext::from_coeffs(other, [0, 300])
  assert_eq(
    error_of(() => ignore(@bfv.encrypt(context, public_key, large, source))),
    Some(PlaintextOutOfRange(index=1, value=300)),
  )
}

///|
test "invalid plaintexts and failing sources are reported" {
  let context = @params.Context::new(@params.Params::seal_default(4096))
  let build = coeffs => {
    error_of(() => ignore(@bfv.Plaintext::from_coeffs(context, coeffs)))
  }
  assert_eq(build([0, 0, 1032192]), None)
  assert_eq(
    build([0, 0, 1032193]),
    Some(PlaintextOutOfRange(index=2, value=1032193)),
  )
  assert_eq(
    build(Array::make(4097, 0)),
    Some(PlaintextTooLong(length=4097, degree=4096)),
  )
  let offline = @sample.RandomSource::from_function(_ => raise Unavailable)
  assert_eq(
    error_of(() => ignore(@bfv.SecretKey::generate(context, offline))),
    Some(Random(Unavailable)),
  )
}

///|
/// Hex SHA-256 of all residues as 64-bit little-endian words.
fn digest(ciphertext : @bfv.Ciphertext, primes : Int32) -> String {
  let hash = @sha256.Sha256()
  for poly in 0..<ciphertext.size() {
    for prime in 0..<primes {
      let residues = ciphertext.residues(poly, prime)
      hash.update(
        Bytes::makei(residues.length() * 8, i => {
          ((residues[i / 8] >> (i % 8 * 8)) & 0xff).to_byte()
        }),
      )
    }
  }
  let digits = "0123456789abcdef"
  let out = StringBuilder()
  for b in hash.finish() {
    for x in [b.to_int() / 16, b.to_int() % 16] {
      out.write_string(digits[x:x + 1].to_owned())
    }
  }
  out.to_string()
}

///|
test "a fixed seed gives the same ciphertext on every backend" {
  let context = @params.Context::new(@params.Params::seal_default(4096))
  let source = seeded(2027)
  let secret_key = @bfv.SecretKey::generate(context, source)
  let public_key = @bfv.PublicKey::generate(context, secret_key, source)
  let message = @bfv.Plaintext::from_coeffs(context, [1, 2, 3])
  let encrypted = @bfv.encrypt(context, public_key, message, source)
  inspect(
    digest(encrypted, 2),
    content="8ab0e0caae50b4d85325945a289502509936df5a36be7a1e7d2ec82b2d581195",
  )
  let relin_keys = @bfv.RelinKeys::generate(context, secret_key, source)
  let square = @bfv.multiply(context, encrypted, encrypted)
  inspect(
    digest(square, 2),
    content="182a8845199ad44abcc7a13e4dde1fc27185de5643711e3243b7b3e298ffd109",
  )
  let relinearized = @bfv.relinearize(context, square, relin_keys)
  inspect(
    digest(relinearized, 2),
    content="0fb6be76d870cdecbc9d75e757ef1d7cf5a39a065d12badf689ac41354ec99da",
  )
}
