///|
priv struct Fixture {
  context : @params.Context
  encoder : @encoder.BatchEncoder
  secret_key : @bfv.SecretKey
  relin_keys : @bfv.RelinKeys
  galois_keys : @bfv.GaloisKeys
  /// Rotations that random sequences may use.
  steps : Array[Int32]
  public_key : @bfv.PublicKey
  source : @sample.RandomSource
  rng : @splitmix.RandomState
}

///|
fn Fixture::new(params : @params.Params, seed : UInt64) -> Fixture raise {
  let context = @params.Context::new(params)
  let source = @sample.RandomSource::insecure_seeded_for_testing(seed)
  let secret_key = @bfv.SecretKey::generate(context, source)
  // Small degrees get the default keys and use every rotation.
  let row = params.degree() / 2
  let (galois_keys, steps) = if row <= 32 {
    (
      @bfv.GaloisKeys::generate(context, secret_key, source),
      Array::makei(2 * row - 1, i => i - row + 1),
    )
  } else {
    let steps = [1, -1]
    (@bfv.GaloisKeys::generate(context, secret_key, source, steps~), steps)
  }
  {
    context,
    encoder: @encoder.BatchEncoder::new(context),
    secret_key,
    relin_keys: @bfv.RelinKeys::generate(context, secret_key, source),
    public_key: @bfv.PublicKey::generate(context, secret_key, source),
    galois_keys,
    steps,
    source,
    rng: @splitmix.RandomState(seed~),
  }
}

///|
fn Fixture::values(self : Fixture) -> Array[UInt64] {
  let t = self.context.params().plain_modulus()
  Array::makei(self.encoder.slots(), _ => {
    let r = self.rng.next_uint64()
    if r % 8 == 0 {
      t - 1
    } else {
      r % t
    }
  })
}

///|
fn Fixture::encrypt(
  self : Fixture,
  values : Array[UInt64],
) -> @bfv.Ciphertext raise {
  let plaintext = self.encoder.encode(values)
  @bfv.encrypt(self.context, self.public_key, plaintext, self.source)
}

///|
fn Fixture::decrypt(
  self : Fixture,
  ciphertext : @bfv.Ciphertext,
) -> Array[UInt64] raise {
  let plaintext = @bfv.decrypt(self.context, self.secret_key, ciphertext)
  self.encoder.decode(plaintext).iter().to_array()
}

///|
/// Rotate both halves to the left.
fn rotate(values : Array[UInt64], steps : Int32) -> Array[UInt64] {
  let row = values.length() / 2
  Array::makei(2 * row, i => {
    values[i / row * row + (i % row + steps + row) % row]
  })
}

///|
/// Exchange the halves.
fn exchange(values : Array[UInt64]) -> Array[UInt64] {
  let row = values.length() / 2
  Array::makei(2 * row, i => values[(i + row) % (2 * row)])
}

///|
/// Apply random operations to an encrypted register and, slot by slot, to the
/// same values in the clear. At most `depth` of them multiply two ciphertexts.
fn Fixture::run_sequence(
  self : Fixture,
  length : Int32,
  depth : Int32,
) -> Unit raise {
  let context = self.context
  let t = context.params().plain_modulus()
  let mut clear = self.values()
  let mut encrypted = self.encrypt(clear)
  let mut multiplications = 0
  let mut plain_multiplications = 0
  for _ in 0..<length {
    let operand = self.values()
    let zip = f => clear.mapi((i, x) => f(x, operand[i]))
    let plain = self.encoder.encode(operand)
    match self.rng.next_uint64() % 11 {
      0 => {
        encrypted = @bfv.add(context, encrypted, self.encrypt(operand))
        clear = zip((x, y) => (x + y) % t)
      }
      1 => {
        encrypted = @bfv.sub(context, encrypted, self.encrypt(operand))
        clear = zip((x, y) => (x + t - y) % t)
      }
      2 => {
        encrypted = @bfv.sub(context, self.encrypt(operand), encrypted)
        clear = zip((x, y) => (y + t - x) % t)
      }
      3 => {
        encrypted = @bfv.negate(context, encrypted)
        clear = zip((x, _) => (t - x) % t)
      }
      4 => {
        encrypted = @bfv.add_plain(context, encrypted, plain)
        clear = zip((x, y) => (x + y) % t)
      }
      5 => {
        encrypted = @bfv.sub_plain(context, encrypted, plain)
        clear = zip((x, y) => (x + t - y) % t)
      }
      6 =>
        if multiplications < depth {
          multiplications = multiplications + 1
          encrypted = @bfv.multiply(context, encrypted, self.encrypt(operand))
          clear = zip((x, y) => x * y % t)
        }
      7 =>
        if encrypted.size() <= 3 {
          encrypted = @bfv.relinearize(context, encrypted, self.relin_keys)
          assert_eq(encrypted.size(), 2)
        }
      8 =>
        if encrypted.size() == 2 {
          let choice = self.rng.next_uint64() % self.steps.length().to_uint64()
          let steps = self.steps[choice.to_int()]
          let keys = self.galois_keys
          encrypted = @bfv.rotate_rows(context, encrypted, steps, keys)
          clear = rotate(clear, steps)
        }
      9 =>
        if encrypted.size() == 2 {
          encrypted = @bfv.rotate_columns(context, encrypted, self.galois_keys)
          clear = exchange(clear)
        }
      _ =>
        if plain_multiplications < 2 {
          plain_multiplications = plain_multiplications + 1
          encrypted = @bfv.mul_plain(context, encrypted, plain)
          clear = zip((x, y) => x * y % t)
        }
    }
  }
  assert_eq(self.decrypt(encrypted), clear)
}

///|
test "2000 random operation sequences agree with plain arithmetic" {
  // Each t is a prime that is 1 modulo 128, as batching requires.
  let primes = @modarith.find_primes(128, 48, 4)
  for t in ([257, 641, 65537, 1032193] : Array[UInt64]) {
    let params = @params.Params::insecure_for_testing(64, primes, t)
    let fixture = Fixture::new(params, t)
    for _ in 0..<500 {
      fixture.run_sequence(10, 2)
    }
  }
}

///|
test "random sequences agree with default parameters" {
  let large = Fixture::new(@params.Params::seal_default(8192), 60)
  for _ in 0..<3 {
    large.run_sequence(8, 1)
  }
}

///|
test "noise after each operation matches SEAL" {
  // `seal_tool evaluate-noise`: sum of 16 fresh ciphertexts 42..43 and
  // 144..144; one multiplication by a random plaintext 20..21 and 121..122.
  // One bit of slack, as for fresh ciphertexts.
  for case in [(4096, 41, 44, 19, 22), (8192, 143, 145, 120, 123)] {
    let (degree, sum_low, sum_high, product_low, product_high) = case
    let f = Fixture::new(@params.Params::seal_default(degree), 61)
    let budget = c => @bfv.noise_budget(f.context, f.secret_key, c)
    let values = f.values()
    let first = f.encrypt(values)
    let mut sum = first
    for _ in 1..<16 {
      sum = @bfv.add(f.context, sum, f.encrypt(values))
    }
    let sum_budget = budget(sum)
    assert_true(sum_budget >= sum_low && sum_budget <= sum_high)
    let plain = f.encoder.encode(values)
    let product_budget = budget(@bfv.mul_plain(f.context, first, plain))
    assert_true(product_budget >= product_low && product_budget <= product_high)
  }
}

///|
test "growing noise ends in an error, never in a wrong result" {
  let f = Fixture::new(@params.Params::seal_default(4096), 62)
  let t = f.context.params().plain_modulus()
  let factor = f.values()
  let plain = f.encoder.encode(factor)
  let mut clear = f.values()
  let mut encrypted = f.encrypt(clear)
  let mut successes = 0
  let mut exhausted = false
  for _ in 0..<5 {
    encrypted = @bfv.mul_plain(f.context, encrypted, plain)
    clear = clear.mapi((i, x) => x * factor[i] % t)
    try {
      assert_eq(f.decrypt(encrypted), clear)
      // Once exhausted, the budget must not come back.
      assert_false(exhausted)
      successes = successes + 1
    } catch {
      @bfv.NoiseBudgetExhausted => exhausted = true
      e => raise e
    }
  }
  assert_true(successes >= 1 && exhausted)
}

///|
test "multiplication depth and noise match SEAL" {
  // `seal_tool multiply-noise`, budget after each squaring and relinearization:
  // 4096: 13..14, then 0. 8192: 113..114, 81..81, 48..49, 14..16, then 0.
  // Two bits of slack: SEAL's product is approximate, ours is exact.
  let cases = [
    (4096, [(13, 14)]),
    (8192, [(113, 114), (81, 81), (48, 49), (14, 16)]),
  ]
  for case in cases {
    let (degree, levels) = case
    let f = Fixture::new(@params.Params::seal_default(degree), 63)
    let t = f.context.params().plain_modulus()
    let mut clear = f.values()
    let mut encrypted = f.encrypt(clear)
    let square = c => {
      @bfv.relinearize(f.context, @bfv.multiply(f.context, c, c), f.relin_keys)
    }
    for level in levels {
      encrypted = square(encrypted)
      clear = clear.map(x => x * x % t)
      let budget = @bfv.noise_budget(f.context, f.secret_key, encrypted)
      assert_true(budget >= level.0 - 2 && budget <= level.1 + 2)
      assert_eq(f.decrypt(encrypted), clear)
    }
    // One more multiplication is too many, and must be reported.
    encrypted = square(encrypted)
    let exhausted = try {
      ignore(f.decrypt(encrypted))
      false
    } catch {
      @bfv.NoiseBudgetExhausted => true
      e => raise e
    }
    assert_true(exhausted)
  }
}
