///|
priv struct Files {
  context : @params.Context
  params : Bytes
  secret_key : Bytes
  public_key : Bytes
  relin_keys : Bytes
  galois_keys : Bytes
  plaintext : Bytes
  ciphertext : Bytes
}

///|
fn Files::new() -> Files raise {
  let context = @params.Context::new(@params.Params::seal_default(4096))
  let source = @sample.RandomSource::insecure_seeded_for_testing(90)
  let secret_key = @bfv.SecretKey::generate(context, source)
  let public_key = @bfv.PublicKey::generate(context, secret_key, source)
  let relin_keys = @bfv.RelinKeys::generate(context, secret_key, source)
  let galois_keys = @bfv.GaloisKeys::generate(
    context,
    secret_key,
    source,
    steps=[1],
    columns=false,
  )
  let plaintext = @bfv.Plaintext::from_coeffs(context, [1, 2, 3])
  let ciphertext = @bfv.encrypt(context, public_key, plaintext, source)
  {
    context,
    params: @sealio.save_params(context.params()),
    secret_key: @sealio.save_secret_key(context, secret_key),
    public_key: @sealio.save_public_key(context, public_key),
    relin_keys: @sealio.save_relin_keys(context, relin_keys),
    galois_keys: @sealio.save_galois_keys(context, galois_keys),
    plaintext: @sealio.save_plaintext(plaintext),
    ciphertext: @sealio.save_ciphertext(context, ciphertext),
  }
}

///|
/// Every kind of file with a function that loads it and drops the result.
fn Files::loaders(
  self : Files,
) -> Array[(String, Bytes, (Bytes) -> Unit raise @sealio.SealError)] {
  let c = self.context
  [
    ("params", self.params, data => ignore(@sealio.load_params(data))),
    (
      "secret key",
      self.secret_key,
      data => ignore(@sealio.load_secret_key(c, data)),
    ),
    (
      "public key",
      self.public_key,
      data => ignore(@sealio.load_public_key(c, data)),
    ),
    (
      "relin keys",
      self.relin_keys,
      data => ignore(@sealio.load_relin_keys(c, data)),
    ),
    (
      "galois keys",
      self.galois_keys,
      data => ignore(@sealio.load_galois_keys(c, data)),
    ),
    (
      "plaintext",
      self.plaintext,
      data => ignore(@sealio.load_plaintext(c, data)),
    ),
    (
      "ciphertext",
      self.ciphertext,
      data => ignore(@sealio.load_ciphertext(c, data)),
    ),
  ]
}

///|
fn error_of(f : () -> Unit raise @sealio.SealError) -> @sealio.SealError? {
  try {
    f()
    None
  } catch {
    e => Some(e)
  }
}

///|
/// Overwrite bytes at an offset.
fn patch(data : Bytes, offset : Int32, bytes : Array[Int32]) -> Bytes {
  let middle = Bytes::from_array(bytes.map(byte => byte.to_byte()))
  data[:offset].to_owned() + middle + data[offset + bytes.length():].to_owned()
}

///|
/// Cut the data and correct the size in the outer header, so that the damage is
/// found further inside.
fn cut(data : Bytes, length : Int32) -> Bytes {
  let short = data[:length].to_owned()
  patch(short, 8, [length & 0xff, (length >> 8) & 0xff, (length >> 16) & 0xff])
}

///|
test "truncated files are rejected" {
  let files = Files::new()
  for entry in files.loaders() {
    let (name, data, load) = entry
    assert_eq((name, error_of(() => load(data))), (name, None))
    let step = data.length() / 40 + 1
    for length = 0; length < data.length(); length = length + step {
      assert_true(error_of(() => load(data[:length].to_owned())) is Some(_))
      if length >= 16 {
        assert_true(error_of(() => load(cut(data, length))) is Some(_))
      }
    }
    assert_true(
      error_of(() => load(data[:data.length() - 1].to_owned())) is Some(_),
    )
    // Extra data at the end, both undeclared and declared.
    let longer = data + b"\x00"
    assert_true(error_of(() => load(longer)) is Some(WrongSize(offset=0, ..)))
    let declared = cut(longer, longer.length())
    assert_true(error_of(() => load(declared)) is Some(WrongSize(offset=0, ..)))
  }
}

///|
test "every byte of the metadata is checked" {
  let files = Files::new()
  for entry in files.loaders() {
    let (name, data, load) = entry
    // Up to the first coefficient, or nearly all of the parameters.
    let end = match name {
      "params" => 112
      "secret key" | "plaintext" => 0x58
      "relin keys" => 0xb1
      // The empty first place, then the key for x -> x^3.
      "galois keys" => 0xb9
      _ => 0x71
    }
    for offset in 0..<end {
      let damaged = patch(data, offset, [data[offset].to_int() ^ 0xff])
      if error_of(() => load(damaged)) is None {
        fail("\{name}: accepted a change at offset \{offset}")
      }
    }
  }
  // The last word of the parameters is t. Another valid t is acceptable, but it
  // must not be mistaken for the original.
  for offset in 121..<129 {
    let damaged = patch(files.params, offset, [
      files.params[offset].to_int() ^ 0xff,
    ])
    let loaded = Some(@sealio.load_params(damaged)) catch { _ => None }
    assert_true(loaded != Some(files.context.params()))
  }
}

///|
test "damaged contents are rejected" {
  let files = Files::new()
  let c = files.context
  let large = Array::make(8, 0xff)
  // A coefficient that is not reduced, in the first and in the last position.
  for data in [files.ciphertext, files.public_key] {
    for offset in [0x71, data.length() - 8] {
      let damaged = patch(data, offset, large)
      let load = if data == files.ciphertext {
        () => ignore(@sealio.load_ciphertext(c, damaged))
      } else {
        () => ignore(@sealio.load_public_key(c, damaged))
      }
      assert_eq(error_of(load), Some(Contents(MalformedResidues)))
    }
  }
  let relin_keys = patch(files.relin_keys, files.relin_keys.length() - 8, large)
  assert_eq(
    error_of(() => ignore(@sealio.load_relin_keys(c, relin_keys))),
    Some(Contents(MalformedResidues)),
  )
  // 1032193 = 0xfc001 is t itself.
  let plaintext = patch(files.plaintext, 0x58 + 8, [0x01, 0xc0, 0x0f])
  assert_eq(
    error_of(() => ignore(@sealio.load_plaintext(c, plaintext))),
    Some(Contents(PlaintextOutOfRange(index=1, value=1032193))),
  )
  // One changed bit in any residue of the secret key.
  for offset in [0x58, 0x58 + 8 * 5000, files.secret_key.length() - 8] {
    let damaged = patch(files.secret_key, offset, [
      files.secret_key[offset].to_int() ^ 1,
    ])
    assert_eq(
      error_of(() => ignore(@sealio.load_secret_key(c, damaged))),
      Some(Contents(NotTernary)),
    )
  }
}

///|
test "unsupported variants are named" {
  let files = Files::new()
  let c = files.context
  let load = data => error_of(() => ignore(@sealio.load_ciphertext(c, data)))
  let data = files.ciphertext
  assert_eq(load(b""), Some(Truncated(offset=0)))
  assert_eq(load(b"not a SEAL file.."), Some(NotSeal(offset=0)))
  assert_eq(load(patch(data, 5, [2])), Some(Compressed(mode=2)))
  assert_eq(
    load(patch(data, 3, [3, 7])),
    Some(UnsupportedVersion(major=3, minor=7)),
  )
  // Formats 4.0 to 4.7 share this layout.
  assert_eq(load(patch(data, 4, [7])), None)
  // Half of the coefficients, as when the other half is replaced by a seed.
  let half = 0x71 + 4096 * 2 * 8
  let inner = half - 0x59
  let seeded = patch(cut(data, half), 0x59 + 8, [
    inner & 0xff,
    (inner >> 8) & 0xff,
    (inner >> 16) & 0xff,
  ])
  assert_eq(load(patch(seeded, 0x69, [0x00, 0x20])), Some(Seeded))
  // A key is not a ciphertext, and other parameters do not fit.
  assert_eq(load(files.public_key), Some(ParameterMismatch))
  let other = @params.Context::new(
    @params.Params::seal_default(4096, plain_modulus=65537),
  )
  assert_eq(
    error_of(() => ignore(@sealio.load_ciphertext(other, data))),
    Some(ParameterMismatch),
  )
}

///|
test "insecure parameter files are rejected" {
  let load = data => error_of(() => ignore(@sealio.load_params(data)))
  let large = @sealio.save_params(@params.Params::seal_default(8192))
  // Degree 4096 instead of 8192, with the same 218-bit modulus.
  assert_eq(
    load(patch(large, 0x11, [0x00, 0x10])),
    Some(Params(Insecure(degree=4096, bits=218, max_bits=109))),
  )
  let small = @sealio.save_params(@params.Params::seal_default(4096))
  assert_eq(
    load(patch(small, 0x11, [0x00, 0x08])),
    Some(Params(UnsupportedDegree(2048))),
  )
  // CKKS is scheme 2.
  assert_eq(
    load(patch(small, 0x10, [2])),
    Some(InvalidField(name="scheme", offset=16, value=2)),
  )
}
