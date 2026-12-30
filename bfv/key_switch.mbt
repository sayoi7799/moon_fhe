///|
/// `target` is s' as NTT values modulo all primes.
fn KeySwitchKey::generate(
  context : @params.Context,
  secret_key : SecretKey,
  target : @rns.RnsPoly,
  source : @sample.RandomSource,
) -> KeySwitchKey raise BfvError {
  let base = context.key_base()
  let special = base.ring(base.size() - 1).modulus().value()
  let parts = []
  for j in 0..<context.data_base().size() {
    let (b, a) = encrypt_zero_symmetric(base, secret_key, source)
    let limbs = Array::makei(base.size(), i => {
      if i == j {
        let ring = base.ring(i)
        ring.add(b.limb(i), ring.scale(target.limb(i), special))
      } else {
        b.limb(i)
      }
    })
    parts.push((@rns.RnsPoly::from_limbs(limbs), a))
  }
  { parts, }
}

///|
/// Given d in coefficient form, return (r_0, r_1) with r_0 + r_1 * s close to
/// d * s' modulo q.
///
/// Multiplying the key by d directly would multiply its error by numbers as
/// large as q. Instead d is split into its residues d_j, which are small, and
/// the sum of d_j * key_j is formed modulo q * P. Dividing by P then removes
/// almost all of the remaining error.
fn KeySwitchKey::switch(
  self : KeySwitchKey,
  context : @params.Context,
  d : @rns.RnsPoly,
) -> (@rns.RnsPoly, @rns.RnsPoly) raise BfvError {
  let base = context.key_base()
  let first = []
  let second = []
  for i in 0..<base.size() {
    let ring = base.ring(i)
    let mut sum0 : @ntt.Poly? = None
    let mut sum1 : @ntt.Poly? = None
    for j, part in self.parts {
      let digit = ring.forward(ring.convert(d.limb(j)))
      let term0 = ring.pointwise(digit, part.0.limb(i))
      let term1 = ring.pointwise(digit, part.1.limb(i))
      sum0 = Some(if sum0 is Some(x) { ring.add(x, term0) } else { term0 })
      sum1 = Some(if sum1 is Some(x) { ring.add(x, term1) } else { term1 })
    }
    // There is at least one ciphertext prime, and so at least one part.
    first.push(ring.inverse(sum0.unwrap()))
    second.push(ring.inverse(sum1.unwrap()))
  }
  let divide = limbs => {
    base.divide_round_last(@rns.RnsPoly::from_limbs(limbs)) catch {
      _ => raise ParameterMismatch
    }
  }
  (divide(first), divide(second))
}

///|
/// Create the keys that `relinearize` needs. They are public: the server gets
/// them, and they do not reveal the secret key.
pub fn RelinKeys::generate(
  context : @params.Context,
  secret_key : SecretKey,
  source : @sample.RandomSource,
) -> RelinKeys raise BfvError {
  if secret_key.id != context.key_id() {
    raise ParameterMismatch
  }
  let square = context.key_base().pointwise(secret_key.s, secret_key.s)
  let key = KeySwitchKey::generate(context, secret_key, square, source)
  { id: context.key_id(), key, }
}

///|
/// Turn a ciphertext with three polynomials into one with two that decrypts to
/// the same message, at the cost of a little noise. Ciphertexts that already
/// have two are returned unchanged.
pub fn relinearize(
  context : @params.Context,
  a : Ciphertext,
  relin_keys : RelinKeys,
) -> Ciphertext raise BfvError {
  a.check(context)
  if relin_keys.id != context.key_id() {
    raise ParameterMismatch
  }
  match a.polys {
    [_, _] => a
    [c0, c1, c2] => {
      let base = context.data_base()
      let (r0, r1) = relin_keys.key.switch(context, c2)
      finish(context, [base.add(c0, r0), base.add(c1, r1)])
    }
    _ => raise CannotRelinearize(a.size())
  }
}
