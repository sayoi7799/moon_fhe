///|
fn error_of(
  f : () -> Unit raise @encoder.EncoderError,
) -> @encoder.EncoderError? {
  try {
    f()
    None
  } catch {
    e => Some(e)
  }
}

///|
test "encoding matches SEAL 4.7.3" {
  // Output of `seal_tool batch-vectors` for v[i] = (i^2 + 3i + 1) mod t:
  // (degree, coeff[0], coeff[1], coeff[n-1], checksum)
  let vectors : Array[(Int32, UInt64, UInt64, UInt64, UInt64)] = [
    (4096, 435536, 480364, 89552, 997422),
    (8192, 701760, 504337, 725502, 342412),
  ]
  for v in vectors {
    let (degree, first, second, last, checksum) = v
    let context = @params.Context::new(@params.Params::seal_default(degree))
    let encoder = @encoder.BatchEncoder::new(context)
    assert_eq(encoder.slots(), degree)
    let t = context.params().plain_modulus()
    let values = Array::makei(degree, i => {
      let x = i.to_uint64()
      (x * x + 3 * x + 1) % t
    })
    let plaintext = encoder.encode(values)
    let coeffs = plaintext.coeffs()
    assert_eq(coeffs[0], first)
    assert_eq(coeffs[1], second)
    assert_eq(coeffs[degree - 1], last)
    let mut sum = 0UL
    for c in coeffs {
      sum = (sum * 3 + c) % t
    }
    assert_eq(sum, checksum)
    assert_eq(encoder.decode(plaintext).iter().to_array(), values)
  }
}

///|
test "signed values and padding round-trip" {
  let context = @params.Context::new(@params.Params::seal_default(4096))
  let encoder = @encoder.BatchEncoder::new(context)
  // (t - 1) / 2 = 516096.
  let values : Array[Int64] = [0, 1, -1, 516096, -516096]
  let decoded = encoder.decode_signed(encoder.encode_signed(values))
  for i in 0..<4096 {
    assert_eq(decoded[i], if i < 5 { values[i] } else { 0 })
  }
  assert_eq(encoder.decode(encoder.encode([]))[4095], 0)
}

///|
test "encoder rejects bad input" {
  let context = @params.Context::new(@params.Params::seal_default(4096))
  let encoder = @encoder.BatchEncoder::new(context)
  assert_eq(
    error_of(() => ignore(encoder.encode([0, 1032193]))),
    Some(ValueOutOfRange(index=1, value=1032193)),
  )
  assert_eq(
    error_of(() => ignore(encoder.encode(Array::make(4097, 0)))),
    Some(TooManyValues(length=4097, slots=4096)),
  )
  for value in ([516097, -516097, -0x8000000000000000L] : Array[Int64]) {
    assert_eq(
      error_of(() => ignore(encoder.encode_signed([value]))),
      Some(SignedValueOutOfRange(index=0, value~)),
    )
  }
  // 65536 is not prime, and 65539 is prime but in the wrong residue class.
  for t in ([65536, 65539] : Array[UInt64]) {
    let other = @params.Context::new(
      @params.Params::seal_default(4096, plain_modulus=t),
    )
    assert_eq(
      error_of(() => ignore(@encoder.BatchEncoder::new(other))),
      Some(BatchingUnsupported(t)),
    )
  }
  // A plaintext from a larger modulus.
  let large = @params.Context::new(
    @params.Params::seal_default(4096, plain_modulus=0x7fffffff),
  )
  let foreign = @bfv.Plaintext::from_coeffs(large, [2000000])
  assert_eq(
    error_of(() => ignore(encoder.decode(foreign))),
    Some(ParameterMismatch),
  )
}

///|
test "batching moduli match the prime search" {
  assert_eq(@params.batching_plain_modulus(4096, 20), 1032193)
  assert_eq(@params.batching_plain_modulus(8192, 20), 1032193)
  assert_true(@params.batching_plain_modulus(8192, 32) >> 31 == 1)
  let failed = bits => {
    try {
      ignore(@params.batching_plain_modulus(8192, bits))
      false
    } catch {
      NoBatchingModulus(..) => true
      _ => false
    }
  }
  assert_true(failed(33))
  assert_true(failed(14))
}
