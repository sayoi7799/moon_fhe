///|
/// Files written by SEAL 4.7.3; see interop/README.md. The secret key is public,
/// so nothing encrypted with these keys is protected.
fn fixture(name : String) -> Bytes raise {
  @fs.read_file_to_bytes("interop/fixtures/\{name}.bin")
}

///|
fn hex(bytes : Bytes) -> String {
  let digits = "0123456789abcdef"
  let out = StringBuilder()
  for b in bytes {
    for x in [b.to_int() / 16, b.to_int() % 16] {
      out.write_string(digits[x:x + 1].to_owned())
    }
  }
  out.to_string()
}

///|
test "files from SEAL load, and saving them again changes nothing" {
  let params = @sealio.load_params(fixture("params"))
  assert_true(params == @params.Params::seal_default(4096))
  let context = @params.Context::new(params)
  let c = context
  let saved = [
    ("params", @sealio.save_params(params)),
    (
      "secret_key",
      @sealio.save_secret_key(
        c,
        @sealio.load_secret_key(c, fixture("secret_key")),
      ),
    ),
    (
      "public_key",
      @sealio.save_public_key(
        c,
        @sealio.load_public_key(c, fixture("public_key")),
      ),
    ),
    (
      "relin_keys",
      @sealio.save_relin_keys(
        c,
        @sealio.load_relin_keys(c, fixture("relin_keys")),
      ),
    ),
    ("a", @sealio.save_ciphertext(c, @sealio.load_ciphertext(c, fixture("a")))),
    (
      "product",
      @sealio.save_ciphertext(c, @sealio.load_ciphertext(c, fixture("product"))),
    ),
    (
      "plain",
      @sealio.save_plaintext(@sealio.load_plaintext(c, fixture("plain"))),
    ),
  ]
  for file in saved {
    assert_true(file.1 == fixture(file.0))
  }
}

///|
test "ciphertexts from SEAL decrypt" {
  let context = @params.Context::new(@sealio.load_params(fixture("params")))
  let encoder = @encoder.BatchEncoder::new(context)
  let t = context.params().plain_modulus()
  let key = @sealio.load_secret_key(context, fixture("secret_key"))
  let slots = name => {
    let ciphertext = @sealio.load_ciphertext(context, fixture(name))
    encoder.decode(@bfv.decrypt(context, key, ciphertext))
  }
  let a = slots("a")
  let product = slots("product")
  for i in 0..<4096 {
    let x = i.to_uint64()
    let expected = (x * x + 3 * x + 1) % t
    assert_eq(a[i], expected)
    assert_eq(product[i], expected * ((7 * x + 2) % t) % t)
  }
}

///|
test "operations produce the same files as SEAL" {
  // BLAKE2b-256 of the files that `seal_tool compute` writes.
  let digests = [
    (
      "negated", "b3828e16df43f6faa51f60405efe9b9e3a697a2502e634b45d5ad7a8426938b3",
    ),
    (
      "add_plain", "4707d545aed87ae3fd8765a249913a9ee1aa94abe51f9fa23e40e66b688891aa",
    ),
    (
      "sub_plain", "b06b47987cf0db1be7aaddf14cf5e86fe04f618bff945883ceff84ad87477863",
    ),
    (
      "mul_plain", "7934371d157fc4fb0e3b8a8063a889ed587a79f2f60dbf47f0380b9fd9dccc30",
    ),
    (
      "mixed_sum", "c407ace9e5523e0f02086bb5eed434d31136d353fe48b5e8398c5148fc69c5f3",
    ),
    (
      "relinearized", "8253386f9ec71a7fa4ca2cc253937b5a316406bab086a34c27f92ceaf9242f65",
    ),
  ]
  let context = @params.Context::new(@sealio.load_params(fixture("params")))
  let a = @sealio.load_ciphertext(context, fixture("a"))
  let product = @sealio.load_ciphertext(context, fixture("product"))
  let plain = @sealio.load_plaintext(context, fixture("plain"))
  let relin_keys = @sealio.load_relin_keys(context, fixture("relin_keys"))
  for entry in digests {
    let (name, expected) = entry
    let result = match name {
      "negated" => @bfv.negate(context, a)
      "add_plain" => @bfv.add_plain(context, a, plain)
      "sub_plain" => @bfv.sub_plain(context, a, plain)
      "mul_plain" => @bfv.mul_plain(context, a, plain)
      "mixed_sum" => @bfv.add(context, a, product)
      _ => @bfv.relinearize(context, product, relin_keys)
    }
    let data = @sealio.save_ciphertext(context, result)
    assert_eq(hex(@blake2b.hash256(data)), expected)
  }
}
