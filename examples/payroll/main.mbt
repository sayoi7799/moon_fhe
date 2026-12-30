///|
/// Encrypted payroll. Each employee encrypts three months of salary; the server
/// adds them up without being able to read any of them.
let salaries : Array[(String, Array[UInt64])] = [
  ("Alice", [18500, 18500, 21000]),
  ("Bob", [12300, 12800, 12800]),
  ("Carol", [25000, 25000, 25500]),
  ("Dave", [9800, 10200, 10200]),
]

///|
/// The server's side. It receives ciphertexts and public parameters only.
fn server_total(
  context : @params.Context,
  uploads : Array[@bfv.Ciphertext],
) -> @bfv.Ciphertext raise {
  let mut total = uploads[0]
  for upload in uploads[1:] {
    total = @bfv.add(context, total, upload)
  }
  total
}

///|
fn run() -> Unit raise {
  // Totals are computed modulo t, so t must exceed the largest possible total.
  let t = @params.batching_plain_modulus(8192, 32)
  let context = @params.Context::new(
    @params.Params::seal_default(8192, plain_modulus=t),
  )
  let encoder = @encoder.BatchEncoder::new(context)

  // Client: keys and encryption. The secret key never leaves this function.
  let random = @sample.RandomSource::system()
  let secret_key = @bfv.SecretKey::generate(context, random)
  let public_key = @bfv.PublicKey::generate(context, secret_key, random)
  let uploads = []
  for entry in salaries {
    let plaintext = encoder.encode(entry.1)
    uploads.push(@bfv.encrypt(context, public_key, plaintext, random))
    println("client: encrypted the salaries of \{entry.0}")
  }

  // Server.
  println("server: sees numbers like \{uploads[0].residues(0, 0)[0]}")
  let encrypted_total = server_total(context, uploads)
  println("server: added \{uploads.length()} ciphertexts")

  // Client.
  let budget = @bfv.noise_budget(context, secret_key, encrypted_total)
  let totals = encoder.decode(
    @bfv.decrypt(context, secret_key, encrypted_total),
  )
  println("client: noise budget left: \{budget} bits")
  for month in 0..<3 {
    println("client: total for month \{month + 1}: \{totals[month]}")
  }
}

///|
fn main {
  run() catch {
    @bfv.BfvError::Random(Unavailable) =>
      println(
        "No secure random source on this platform. Run with --target native or js.",
      )
    e => println("failed: \{e}")
  }
}
