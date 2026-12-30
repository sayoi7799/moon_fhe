///|
fn rejection(
  degree : Int32,
  coeff_modulus : Array[UInt64],
  plain_modulus : UInt64,
) -> @params.ParamsError? {
  try {
    let params = @params.Params::new(degree, coeff_modulus, plain_modulus)
    ignore(@params.Context::new(params))
    None
  } catch {
    e => Some(e)
  }
}

///|
/// SEAL prints a parms_id as four little-endian words.
fn words(id : @params.ParmsId) -> Array[UInt64] {
  let bytes = id.to_bytes()
  Array::makei(4, i => {
    let mut word = 0UL
    for j = 7; j >= 0; j = j - 1 {
      word = (word << 8) | bytes[8 * i + j].to_uint64()
    }
    word
  })
}

///|
test "parameter identifiers match SEAL 4.7.3" {
  let small = @params.Context::new(@params.Params::seal_default(4096))
  assert_eq(words(small.key_id()), [
    0xd529462e17b0f051, 0xc057c2c7d402188f, 0x61f6dbdc01de0d10, 0xbff9017e62a404e0,
  ])
  assert_eq(words(small.data_id()), [
    0x19fe3c41a79c7734, 0x9ba4584646042a04, 0x2f628bddaaacbd4f, 0x0287b72ae1b99a4a,
  ])
  let large = @params.Context::new(@params.Params::seal_default(8192))
  assert_eq(words(large.key_id()), [
    0xf9ece899e98dc76c, 0x461b0a7748fa8c61, 0x88e468603ecbbd8e, 0x75feb3e1288c08b8,
  ])
  assert_eq(words(large.data_id()), [
    0x23ae23fc1ed2a1b6, 0x90ae48e187641b71, 0xd7611ddf0056f6a7, 0xd4ce43eef038575f,
  ])
}

///|
test "insecure or malformed parameters are rejected" {
  let good : Array[UInt64] = [0xffffee001, 0xffffc4001, 0x1ffffe0001]
  assert_eq(rejection(4096, good, 1032193), None)
  assert_eq(rejection(2048, good, 1032193), Some(UnsupportedDegree(2048)))
  assert_eq(rejection(16384, good, 1032193), Some(UnsupportedDegree(16384)))
  // One bit too many: 110 instead of 109.
  let longer = @modarith.find_primes(8192, 38, 1)[0]
  assert_eq(
    rejection(4096, [0xffffee001, 0xffffc4001, longer], 1032193),
    Some(Insecure(degree=4096, bits=110, max_bits=109)),
  )
  // The modulus for degree 8192 is far too long for 4096.
  let large = @params.Params::seal_default(8192).coeff_modulus()
  assert_eq(
    rejection(4096, large, 1032193),
    Some(Insecure(degree=4096, bits=218, max_bits=109)),
  )
  assert_eq(rejection(4096, [0xffffee001], 1032193), Some(TooFewPrimes(1)))
  assert_eq(rejection(4096, [], 1032193), Some(TooFewPrimes(0)))
  assert_eq(
    rejection(4096, [0xffffee001, 0xffffee001], 1032193),
    Some(InvalidCoeffModulus(0xffffee001)),
  )
  assert_eq(
    rejection(4096, [0xffffee001, 0xffffee003], 1032193),
    Some(InvalidCoeffModulus(0xffffee003)),
  )
  for t in ([0, 1, 0x100000000, 0xffffee001] : Array[UInt64]) {
    assert_eq(rejection(4096, good, t), Some(InvalidPlainModulus(t)))
  }
}

///|
test "bad primes are rejected before a context is built" {
  let error = (degree, second) => {
    try {
      ignore(
        @params.Params::insecure_for_testing(degree, [0xffffee001, second], 257),
      )
      None
    } catch {
      e => Some(e)
    }
  }
  let long = @modarith.find_primes(8192, 51, 1)[0]
  // Composite, wrong residue class for the degree, too long.
  for q in ([8193, 12289, long] : Array[UInt64]) {
    assert_eq(error(4096, q), Some(@params.ParamsError::InvalidCoeffModulus(q)))
  }
  assert_eq(error(0, 12289), Some(UnsupportedDegree(0)))
}
