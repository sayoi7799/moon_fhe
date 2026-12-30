///|
fn small_fixture(t : UInt64, seed : UInt64) -> Fixture raise {
  let primes = @modarith.find_primes(128, 48, 3)
  Fixture::new(@params.Params::insecure_for_testing(64, primes, t), seed)
}

///|
test "every rotation moves the slots as documented" {
  let f = small_fixture(257, 64)
  let values = f.values()
  let encrypted = f.encrypt(values)
  for steps in -31..<32 {
    let result = @bfv.rotate_rows(f.context, encrypted, steps, f.galois_keys)
    assert_eq(f.decrypt(result), rotate(values, steps))
  }
  let result = @bfv.rotate_columns(f.context, encrypted, f.galois_keys)
  assert_eq(f.decrypt(result), exchange(values))
  // Left by one: the first slot receives the second value.
  let left = @bfv.rotate_rows(f.context, encrypted, 1, f.galois_keys)
  assert_eq(f.decrypt(left)[0], values[1])
}

///|
test "a rotation costs little noise" {
  let f = Fixture::new(@params.Params::seal_default(8192), 65)
  let values = f.values()
  let mut encrypted = f.encrypt(values)
  let before = @bfv.noise_budget(f.context, f.secret_key, encrypted)
  for _ in 0..<4 {
    encrypted = @bfv.rotate_rows(f.context, encrypted, -1, f.galois_keys)
  }
  let after = @bfv.noise_budget(f.context, f.secret_key, encrypted)
  assert_eq(f.decrypt(encrypted), rotate(values, -4))
  assert_true(before - after <= 8)
}

///|
test "impossible rotations are reported" {
  let f = small_fixture(257, 66)
  let encrypted = f.encrypt(f.values())
  let error = (ciphertext, steps, keys) => {
    try {
      ignore(@bfv.rotate_rows(f.context, ciphertext, steps, keys))
      None
    } catch {
      e => Some(e)
    }
  }
  for steps in [32, -32, 1000, -2147483648] {
    assert_eq(
      error(encrypted, steps, f.galois_keys),
      Some(@bfv.BfvError::InvalidRotation(steps)),
    )
  }
  let product = @bfv.multiply(f.context, encrypted, encrypted)
  assert_eq(error(product, 1, f.galois_keys), Some(CannotRotate(3)))
  // Keys for 1 and 4 cover 5 = 1 + 4, but not 2 or 3 = -1 + 4.
  let few = @bfv.GaloisKeys::generate(
    f.context,
    f.secret_key,
    f.source,
    steps=[1, 4, 0, 1],
    columns=false,
  )
  assert_eq(few.exponents(), [3, 81])
  assert_eq(error(encrypted, 5, few), None)
  assert_eq(error(encrypted, 0, few), None)
  assert_eq(error(encrypted, 2, few), Some(MissingGaloisKey(Some(2))))
  assert_eq(error(encrypted, 3, few), Some(MissingGaloisKey(Some(3))))
  // 3 = -1 + 4 and 7 = -1 + 8, never 1 + 2 or 1 + 2 + 4.
  let signed = @bfv.GaloisKeys::generate(
    f.context,
    f.secret_key,
    f.source,
    steps=[-1, 4, 8],
    columns=false,
  )
  for steps in [3, 7] {
    assert_eq(error(encrypted, steps, signed), None)
  }
  let columns = try {
    ignore(@bfv.rotate_columns(f.context, encrypted, few))
    None
  } catch {
    e => Some(e)
  }
  assert_eq(columns, Some(MissingGaloisKey(None)))
  let other = small_fixture(641, 66)
  assert_eq(error(encrypted, 1, other.galois_keys), Some(ParameterMismatch))
}
