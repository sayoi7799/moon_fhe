///|
fn error_of(f : () -> Unit raise @sample.RandomError) -> @sample.RandomError? {
  try {
    f()
    None
  } catch {
    e => Some(e)
  }
}

///|
test "uniform samples stay in range and fill it" {
  let source = @sample.RandomSource::insecure_seeded_for_testing(1)
  for bound in ([1, 2, 3, 255, 256, 257, 65537, 0xfffffebc001] : Array[UInt64]) {
    let samples = @sample.uniform(source, 4000, bound)
    let mut low = 0
    for x in samples {
      assert_true(x < bound)
      if x < bound / 2 {
        low = low + 1
      }
    }
    // Expected 2000 with standard deviation below 32 for even splits.
    if bound > 65536 {
      assert_true(low > 1800 && low < 2200)
    }
  }
  // All residues of a small bound occur equally often: 8000 +- 7 sigma.
  let counts = FixedArray::make(5, 0)
  for x in @sample.uniform(source, 40000, 5) {
    counts[x.to_int()] = counts[x.to_int()] + 1
  }
  for c in counts {
    assert_true((c - 8000).abs() < 560)
  }
}

///|
test "ternary samples are balanced" {
  let source = @sample.RandomSource::insecure_seeded_for_testing(2)
  let counts = FixedArray::make(3, 0)
  for x in @sample.ternary(source, 30000) {
    counts[x + 1] = counts[x + 1] + 1
  }
  for c in counts {
    assert_true((c - 10000).abs() < 570)
  }
}

///|
test "centered binomial has SEAL's shape" {
  let source = @sample.RandomSource::insecure_seeded_for_testing(3)
  let n = 60000
  let mut sum = 0
  let mut squares = 0
  for x in @sample.centered_binomial(source, n) {
    assert_true(x >= -21 && x <= 21)
    sum = sum + x
    squares = squares + x * x
  }
  // Mean 0 and variance 10.5.
  assert_true(sum.abs() < 6000)
  assert_true((squares - 630000).abs() < 25000)
  // Only 21 bits per half are used, and the halves are subtracted.
  let ones = @sample.RandomSource::from_function(n => {
    Bytes::makei(n, i => if i % 6 < 3 { b'\xff' } else { b'\x00' })
  })
  assert_eq(@sample.centered_binomial(ones, 2), [21, 21])
  let zeros = @sample.RandomSource::from_function(n => {
    Bytes::makei(n, i => if i % 6 < 3 { b'\x00' } else { b'\xff' })
  })
  assert_eq(@sample.centered_binomial(zeros, 1), [-21])
}

///|
test "seeded source is a reproducible stream" {
  let a = @sample.RandomSource::insecure_seeded_for_testing(7)
  let b = @sample.RandomSource::insecure_seeded_for_testing(7)
  let c = @sample.RandomSource::insecure_seeded_for_testing(8)
  let first = a.bytes(100)
  assert_eq(first, b.bytes(100))
  assert_true(first != a.bytes(100))
  assert_true(first != c.bytes(100))
}

///|
test "broken sources are reported" {
  let short = @sample.RandomSource::from_function(n => Bytes::make(n - 1, 0))
  assert_eq(
    error_of(() => ignore(@sample.ternary(short, 10))),
    Some(WrongLength(expected=10, actual=9)),
  )
  // Every candidate is rejected, so this must end with an error, not hang.
  let stuck = @sample.RandomSource::from_function(n => Bytes::make(n, 0xff))
  assert_eq(error_of(() => ignore(@sample.ternary(stuck, 10))), Some(NotRandom))
  assert_eq(
    error_of(() => ignore(@sample.uniform(stuck, 10, 65537))),
    Some(NotRandom),
  )
  let failing = @sample.RandomSource::from_function(_ => raise Failed("offline"))
  assert_eq(error_of(() => ignore(failing.bytes(1))), Some(Failed("offline")))
}

///|
test "system source works or says that it is unavailable" {
  let source = @sample.RandomSource::system()
  let outcome = error_of(() => assert_true_random(source.bytes(100000)))
  let expected : @sample.RandomError? = unavailable_on_wasm()
  assert_eq(outcome, expected)
}

///|
#cfg(target="wasm-gc")
fn unavailable_on_wasm() -> @sample.RandomError? {
  Some(Unavailable)
}

///|
#cfg(not(target="wasm-gc"))
fn unavailable_on_wasm() -> @sample.RandomError? {
  None
}

///|
/// The buffer must be filled to the end, not only its first chunk.
fn assert_true_random(bytes : Bytes) -> Unit raise @sample.RandomError {
  let mut zeros = 0
  for i in 90000..<100000 {
    if bytes[i] == 0 {
      zeros = zeros + 1
    }
  }
  if zeros > 100 {
    raise Failed("\{zeros} zero bytes")
  }
}
