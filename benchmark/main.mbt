///|
/// Print the fastest of several runs in milliseconds.
fn measure(name : String, action : () -> Unit raise) -> Unit raise {
  let mut best = 1.0e12
  for _ in 0..<7 {
    let start = @bench.monotonic_clock_start()
    action()
    let elapsed = @bench.monotonic_clock_end(start)
    if elapsed < best {
      best = elapsed
    }
  }
  println("| \{name} | \{(best / 10.0).round() / 100.0} |")
}

///|
fn run(degree : Int32) -> Unit raise {
  println("\nn = \{degree}\n\n| operation | ms |\n|---|---|")
  let params = @params.Params::seal_default(degree)
  measure("context", () => ignore(@params.Context::new(params)))
  let context = @params.Context::new(params)
  let encoder = @encoder.BatchEncoder::new(context)
  // A fixed seed makes the numbers comparable; never do this with real data.
  let source = @sample.RandomSource::insecure_seeded_for_testing(1)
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
  let values = Array::makei(degree, i => i.to_uint64())
  let plaintext = encoder.encode(values)
  let a = @bfv.encrypt(context, public_key, plaintext, source)
  let product = @bfv.multiply(context, a, a)
  measure("encode", () => ignore(encoder.encode(values)))
  measure("encrypt", () => {
    ignore(@bfv.encrypt(context, public_key, plaintext, source))
  })
  measure("decrypt", () => ignore(@bfv.decrypt(context, secret_key, a)))
  measure("add", () => ignore(@bfv.add(context, a, a)))
  measure("mul_plain", () => ignore(@bfv.mul_plain(context, a, plaintext)))
  let b = @bfv.encrypt(context, public_key, plaintext, source)
  measure("multiply (exact)", () => ignore(@bfv.multiply(context, a, b)))
  measure("rotate_rows", () => {
    ignore(@bfv.rotate_rows(context, a, 1, galois_keys))
  })
  measure("relinearize", () => {
    ignore(@bfv.relinearize(context, product, relin_keys))
  })
}

///|
fn main {
  try {
    run(4096)
    run(8192)
  } catch {
    e => println("failed: \{e}")
  }
}
