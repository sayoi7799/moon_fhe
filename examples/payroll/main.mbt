///|
/// Encrypted payroll. Every department packs its salaries into one ciphertext.
/// The server computes the total without being able to read any salary.
let departments : Array[(String, Int32)] = [
  ("engineering", 1000),
  ("sales", 640),
  ("support", 325),
]

///|
/// Made-up salaries between 8000 and 38000.
fn salaries(department : Int32, count : Int32) -> Array[UInt64] {
  Array::makei(count, i => {
    (8000 + (i + 1) * (department + 3) * 7919 % 30001).to_uint64()
  })
}

///|
/// Salaries per ciphertext, a power of two. More slots need more rotations.
const CAPACITY : Int32 = 1024

///|
/// The server's side. It receives ciphertexts and public keys only.
fn server_total(
  context : @params.Context,
  uploads : Array[@bfv.Ciphertext],
  galois_keys : @bfv.GaloisKeys,
) -> @bfv.Ciphertext raise {
  let mut total = uploads[0]
  for upload in uploads[1:] {
    total = @bfv.add(context, total, upload)
  }
  // Add neighbours, then neighbouring pairs, and so on. In the end the first
  // slot holds the sum of all slots.
  for step = 1; step < CAPACITY; step = step * 2 {
    let rotated = @bfv.rotate_rows(context, total, step, galois_keys)
    total = @bfv.add(context, total, rotated)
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
  let steps = []
  for step = 1; step < CAPACITY; step = step * 2 {
    steps.push(step)
  }
  let galois_keys = @bfv.GaloisKeys::generate(
    context,
    secret_key,
    random,
    steps~,
    columns=false,
  )
  let uploads = []
  let mut expected = 0UL
  for i, department in departments {
    let values = salaries(i, department.1)
    for value in values {
      expected = expected + value
    }
    let plaintext = encoder.encode(values)
    uploads.push(@bfv.encrypt(context, public_key, plaintext, random))
    println("client: encrypted \{department.1} salaries of \{department.0}")
  }

  // Server.
  println("server: sees numbers like \{uploads[0].residues(0, 0)[0]}")
  let encrypted_total = server_total(context, uploads, galois_keys)
  println("server: added everything up")

  // Client. The other slots hold partial sums, which is fine here because the
  // client owns all of the data.
  let budget = @bfv.noise_budget(context, secret_key, encrypted_total)
  let totals = encoder.decode(
    @bfv.decrypt(context, secret_key, encrypted_total),
  )
  println("client: noise budget left: \{budget} bits")
  println("client: total \{totals[0]}, computed in the clear \{expected}")
  if totals[0] != expected {
    fail("the totals differ")
  }
}

///|
fn main {
  run() catch {
    @bfv.BfvError::Random(Unavailable) =>
      println(
        "No secure random source on this platform. Run with --target native or js.",
      )
    e => {
      println("failed: \{e}")
      @env.exit(1)
    }
  }
}
