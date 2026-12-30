///|
/// Encrypt with the public key.
///
/// As in SEAL, zero is encrypted modulo all primes and then divided by the
/// last one, which shrinks the noise. The scaled message is added afterwards.
pub fn encrypt(
  context : @params.Context,
  public_key : PublicKey,
  plaintext : Plaintext,
  source : @sample.RandomSource,
) -> Ciphertext raise BfvError {
  if public_key.id != context.key_id() {
    raise ParameterMismatch
  }
  let scaled = scale_message(context, plaintext)
  let polys = []
  for poly in encrypt_zero(context, public_key, source) {
    polys.push(context.key_base().divide_round_last(poly)) catch {
      _ => raise ParameterMismatch
    }
  }
  polys[0] = context.data_base().add(polys[0], scaled)
  { id: context.data_id(), polys, }
}

///|
/// (b*u + e_0, a*u + e_1) modulo all primes, in coefficient form.
fn encrypt_zero(
  context : @params.Context,
  public_key : PublicKey,
  source : @sample.RandomSource,
) -> Array[@rns.RnsPoly] raise BfvError {
  let base = context.key_base()
  let mask = @sample.ternary(source, base.degree()) catch {
    e => raise Random(e)
  }
  let u = base.forward(embed(base, mask))
  let polys = []
  for key in [public_key.b, public_key.a] {
    let masked = base.inverse(base.pointwise(key, u))
    polys.push(base.add(masked, embed(base, sample_error(base, source))))
  }
  polys
}

///|
/// round(q * m / t) modulo each ciphertext prime.
///
/// Written as floor(q/t) * m + floor(((q mod t) * m + floor((t+1)/2)) / t), so
/// that every intermediate value fits 64 bits for t up to 32 bits.
fn scale_message(
  context : @params.Context,
  plaintext : Plaintext,
) -> @rns.RnsPoly raise BfvError {
  let base = context.data_base()
  let t = context.params().plain_modulus()
  let m = plaintext.coeffs
  if m.length() != base.degree() {
    raise ParameterMismatch
  }
  for index, value in m {
    if value >= t {
      raise PlaintextOutOfRange(index~, value~)
    }
  }
  let (delta, remainder) = base
    .product()
    .div_rem(@bigint.BigInt::from_uint64(t))
  let q_mod_t = remainder.to_uint64()
  let rounding = m.map(x => (x * q_mod_t + (t + 1) / 2) / t)
  let limbs = []
  for i in 0..<base.size() {
    let ring = base.ring(i)
    let q = @bigint.BigInt::from_uint64(ring.modulus().value())
    let limb = ring.add(
      ring.scale(ring.from_residues(m), (delta % q).to_uint64()),
      ring.from_residues(rounding),
    ) catch {
      _ => raise ParameterMismatch
    }
    limbs.push(limb)
  }
  @rns.RnsPoly::from_limbs(limbs)
}

///|
/// c_0 + c_1*s + c_2*s^2 + ... as integers in [0, q).
fn phase(
  context : @params.Context,
  secret_key : SecretKey,
  ciphertext : Ciphertext,
) -> FixedArray[@bigint.BigInt] raise BfvError {
  if secret_key.id != context.key_id() || ciphertext.id != context.data_id() {
    raise ParameterMismatch
  }
  let base = context.data_base()
  let s = secret_key.s.prefix(base.size())
  let polys = ciphertext.polys
  // Horner's rule on NTT values.
  let mut sum = base.forward(polys[polys.length() - 1])
  for i = polys.length() - 2; i >= 0; i = i - 1 {
    let product = base.pointwise(sum, s)
    sum = if i == 0 {
      base.add(base.inverse(product), polys[0])
    } else {
      base.add(product, base.forward(polys[i]))
    }
  }
  base.compose(sum)
}

///|
/// The rounded message, and the budget left in bits.
fn decrypt_with_budget(
  context : @params.Context,
  secret_key : SecretKey,
  ciphertext : Ciphertext,
) -> (Plaintext, Int32) raise BfvError {
  let q = context.data_base().product()
  let t = context.params().plain_modulus()
  let big_t = @bigint.BigInt::from_uint64(t)
  let mut largest = @bigint.BigInt::from_int(0)
  // t * x = m * q + r with |r| <= q/2. The message is m mod t and r is the
  // noise times t; decryption is correct while |r| < q/2.
  let coeffs = phase(context, secret_key, ciphertext).map(x => {
    let (quotient, rest) = (x * big_t).div_rem(q)
    let complement = q - rest
    let round_up = complement <= rest
    let noise = if round_up { complement } else { rest }
    if noise > largest {
      largest = noise
    }
    let m = quotient.to_uint64() + (if round_up { 1 } else { 0 })
    if m == t {
      0UL
    } else {
      m
    }
  })
  let budget = q.bit_length() - largest.bit_length() - 1
  ({ coeffs, }, if budget > 0 { budget } else { 0 })
}

///|
/// Bits of noise the ciphertext can still absorb, computed as SEAL does. Zero
/// means that decryption is no longer reliable.
pub fn noise_budget(
  context : @params.Context,
  secret_key : SecretKey,
  ciphertext : Ciphertext,
) -> Int32 raise BfvError {
  decrypt_with_budget(context, secret_key, ciphertext).1
}

///|
/// Decrypt, or raise `NoiseBudgetExhausted` instead of returning a wrong
/// message. A wrong secret key is reported the same way: it leaves noise spread
/// over the whole modulus, and so no budget.
pub fn decrypt(
  context : @params.Context,
  secret_key : SecretKey,
  ciphertext : Ciphertext,
) -> Plaintext raise BfvError {
  let (plaintext, budget) = decrypt_with_budget(context, secret_key, ciphertext)
  if budget == 0 {
    raise NoiseBudgetExhausted
  }
  plaintext
}
