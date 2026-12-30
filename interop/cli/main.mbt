///|
/// MoonBit side of the interoperability test. `seal_tool` has the same three
/// commands with the same files; see interop/README.md.
///
///   make DIR DEGREE   write keys, two ciphertexts, a plaintext and a product
///   compute DIR       read those files and write the results of all operations
///   verify DIR        decrypt the results and compare them with expected ones
priv struct Session {
  dir : String
  context : @params.Context
  encoder : @encoder.BatchEncoder
  /// Test randomness, so that every backend writes identical files.
  source : @sample.RandomSource
}

///|
fn Session::read(self : Session, name : String) -> Bytes raise {
  @fs.read_file_to_bytes("\{self.dir}/\{name}.bin")
}

///|
fn Session::write(self : Session, name : String, data : Bytes) -> Unit raise {
  @fs.write_bytes_to_file("\{self.dir}/\{name}.bin", data)
}

///|
fn Session::new(dir : String, params : @params.Params) -> Session raise {
  let context = @params.Context::new(params)
  {
    dir,
    context,
    encoder: @encoder.BatchEncoder::new(context),
    source: @sample.RandomSource::insecure_seeded_for_testing(5),
  }
}

///|
fn Session::open(dir : String) -> Session raise {
  let data = @fs.read_file_to_bytes("\{dir}/params.bin")
  Session::new(dir, @sealio.load_params(data))
}

///|
fn Session::ciphertext(self : Session, name : String) -> @bfv.Ciphertext raise {
  @sealio.load_ciphertext(self.context, self.read(name))
}

///|
/// The slots of the inputs a, b and of the plaintext, all modulo t.
fn Session::values(self : Session, name : String) -> Array[UInt64] {
  let t = self.context.params().plain_modulus()
  Array::makei(self.encoder.slots(), i => {
    let i = i.to_uint64()
    match name {
      "a" => (i * i + 3 * i + 1) % t
      "b" => (7 * i + 2) % t
      _ => (5 * i + 3) % t
    }
  })
}

///|
fn Session::check(
  self : Session,
  key : @bfv.SecretKey,
  name : String,
  ciphertext : @bfv.Ciphertext,
  expected : Array[UInt64],
) -> Unit raise {
  let plaintext = @bfv.decrypt(self.context, key, ciphertext)
  if self.encoder.decode(plaintext).iter().to_array() != expected {
    fail("\{name}: wrong decryption")
  }
}

///|
fn make(dir : String, degree : Int32) -> Unit raise {
  let s = Session::new(dir, @params.Params::seal_default(degree))
  let context = s.context
  let secret_key = @bfv.SecretKey::generate(context, s.source)
  let public_key = @bfv.PublicKey::generate(context, secret_key, s.source)
  let relin_keys = @bfv.RelinKeys::generate(context, secret_key, s.source)
  // Rotating by 3 has no key of its own and must be split into -1 and 4.
  let galois_keys = @bfv.GaloisKeys::generate(context, secret_key, s.source, steps=[
    1, -1, 4, -2,
  ])
  let encrypt = name => {
    let plaintext = s.encoder.encode(s.values(name))
    @bfv.encrypt(context, public_key, plaintext, s.source)
  }
  let a = encrypt("a")
  let b = encrypt("b")
  s.write("params", @sealio.save_params(context.params()))
  s.write("secret_key", @sealio.save_secret_key(context, secret_key))
  s.write("public_key", @sealio.save_public_key(context, public_key))
  s.write("relin_keys", @sealio.save_relin_keys(context, relin_keys))
  s.write("galois_keys", @sealio.save_galois_keys(context, galois_keys))
  s.write("a", @sealio.save_ciphertext(context, a))
  s.write("b", @sealio.save_ciphertext(context, b))
  s.write("plain", @sealio.save_plaintext(s.encoder.encode(s.values("plain"))))
  let product = @bfv.multiply(context, a, b)
  s.write("product", @sealio.save_ciphertext(context, product))
}

///|
/// Operations whose result is fixed by the input files, so that SEAL and this
/// library must produce the same bytes.
fn Session::deterministic(
  self : Session,
) -> Array[(String, @bfv.Ciphertext, Array[UInt64])] raise {
  let context = self.context
  let t = context.params().plain_modulus()
  let a = self.ciphertext("a")
  let b = self.ciphertext("b")
  let product = self.ciphertext("product")
  let plain = @sealio.load_plaintext(context, self.read("plain"))
  let relin_keys = @sealio.load_relin_keys(context, self.read("relin_keys"))
  let galois_keys = @sealio.load_galois_keys(context, self.read("galois_keys"))
  let row = self.encoder.slots() / 2
  let rotated = steps => {
    let values = self.values("a")
    Array::makei(2 * row, i => {
      values[i / row * row + (i % row + steps + row) % row]
    })
  }
  let x = self.values("a")
  let y = self.values("b")
  let p = self.values("plain")
  let slots = f => Array::makei(self.encoder.slots(), f)
  [
    ("sum", @bfv.add(context, a, b), slots(i => (x[i] + y[i]) % t)),
    ("difference", @bfv.sub(context, a, b), slots(i => (x[i] + t - y[i]) % t)),
    ("negated", @bfv.negate(context, a), slots(i => (t - x[i]) % t)),
    (
      "add_plain",
      @bfv.add_plain(context, a, plain),
      slots(i => (x[i] + p[i]) % t),
    ),
    (
      "sub_plain",
      @bfv.sub_plain(context, a, plain),
      slots(i => (x[i] + t - p[i]) % t),
    ),
    (
      "mul_plain",
      @bfv.mul_plain(context, a, plain),
      slots(i => x[i] * p[i] % t),
    ),
    (
      "mixed_sum",
      @bfv.add(context, a, product),
      slots(i => (x[i] + x[i] * y[i]) % t),
    ),
    (
      "relinearized",
      @bfv.relinearize(context, product, relin_keys),
      slots(i => x[i] * y[i] % t),
    ),
    ("rotated_1", @bfv.rotate_rows(context, a, 1, galois_keys), rotated(1)),
    ("rotated_-2", @bfv.rotate_rows(context, a, -2, galois_keys), rotated(-2)),
    ("rotated_3", @bfv.rotate_rows(context, a, 3, galois_keys), rotated(3)),
    (
      "columns",
      @bfv.rotate_columns(context, a, galois_keys),
      slots(i => x[(i + row) % (2 * row)]),
    ),
  ]
}

///|
fn compute(dir : String) -> Unit raise {
  let s = Session::open(dir)
  let context = s.context
  // Reading a file and writing it again must not change a byte.
  let secret_key = @sealio.load_secret_key(context, s.read("secret_key"))
  let public_key = @sealio.load_public_key(context, s.read("public_key"))
  let relin_keys = @sealio.load_relin_keys(context, s.read("relin_keys"))
  let galois_keys = @sealio.load_galois_keys(context, s.read("galois_keys"))
  let plain = @sealio.load_plaintext(context, s.read("plain"))
  let a = s.ciphertext("a")
  let b = s.ciphertext("b")
  let product = s.ciphertext("product")
  for
    file in [
      ("params", @sealio.save_params(context.params())),
      ("secret_key", @sealio.save_secret_key(context, secret_key)),
      ("public_key", @sealio.save_public_key(context, public_key)),
      ("relin_keys", @sealio.save_relin_keys(context, relin_keys)),
      ("galois_keys", @sealio.save_galois_keys(context, galois_keys)),
      ("plain", @sealio.save_plaintext(plain)),
      ("a", @sealio.save_ciphertext(context, a)),
      ("product", @sealio.save_ciphertext(context, product)),
    ] {
    if file.1 != s.read(file.0) {
      fail("\{file.0}: saving again changed the file")
    }
  }
  if s.encoder.decode(plain).iter().to_array() != s.values("plain") {
    fail("plain: wrong decoding")
  }
  let t = context.params().plain_modulus()
  let x = s.values("a")
  let y = s.values("b")
  s.check(secret_key, "a", a, x)
  s.check(secret_key, "b", b, y)
  s.check(secret_key, "product", product, x.mapi((i, v) => v * y[i] % t))
  for result in s.deterministic() {
    s.write("out_\{result.0}", @sealio.save_ciphertext(context, result.1))
  }
  let encrypted = @bfv.encrypt(context, public_key, plain, s.source)
  s.write("out_encrypted", @sealio.save_ciphertext(context, encrypted))
  let square = @bfv.multiply(context, a, b)
  s.write("out_product", @sealio.save_ciphertext(context, square))
  let reduced = @bfv.relinearize(context, square, relin_keys)
  s.write("out_reduced", @sealio.save_ciphertext(context, reduced))
}

///|
fn verify(dir : String) -> Unit raise {
  let s = Session::open(dir)
  let secret_key = @sealio.load_secret_key(s.context, s.read("secret_key"))
  let mut identical = 0
  for result in s.deterministic() {
    let (name, ours, expected) = result
    let data = s.read("out_\{name}")
    let theirs = @sealio.load_ciphertext(s.context, data)
    s.check(secret_key, name, theirs, expected)
    if data != @sealio.save_ciphertext(s.context, ours) {
      fail("\{name}: bytes differ")
    }
    identical = identical + 1
  }
  let t = s.context.params().plain_modulus()
  let y = s.values("b")
  let product = s.values("a").mapi((i, v) => v * y[i] % t)
  s.check(
    secret_key,
    "encrypted",
    s.ciphertext("out_encrypted"),
    s.values("plain"),
  )
  s.check(secret_key, "product", s.ciphertext("out_product"), product)
  s.check(secret_key, "reduced", s.ciphertext("out_reduced"), product)
  println(
    "moon_fhe: \{identical + 3} results decrypted, \{identical} byte-identical",
  )
}

///|
fn main {
  let args = @env.args()
  // The number of leading host arguments differs between backends.
  let start = args.search_by(arg => {
    arg == "make" || arg == "compute" || arg == "verify"
  })
  try {
    match args[start.unwrap_or(args.length()):] {
      ["make", dir, "4096"] => make(dir, 4096)
      ["make", dir, "8192"] => make(dir, 8192)
      ["compute", dir] => compute(dir)
      ["verify", dir] => verify(dir)
      _ => fail("usage: make DIR 4096|8192 | compute DIR | verify DIR")
    }
  } catch {
    e => {
      println("error: \{e}")
      @env.exit(1)
    }
  }
}
