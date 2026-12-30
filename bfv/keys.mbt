///|
/// Sample a uniform ternary secret key.
pub fn SecretKey::generate(
  context : @params.Context,
  source : @sample.RandomSource,
) -> SecretKey raise BfvError {
  let base = context.key_base()
  let secret = @sample.ternary(source, base.degree()) catch {
    e => raise Random(e)
  }
  { id: context.key_id(), s: base.forward(embed(base, secret)), }
}

///|
/// Derive a fresh public key from a secret key.
pub fn PublicKey::generate(
  context : @params.Context,
  secret_key : SecretKey,
  source : @sample.RandomSource,
) -> PublicKey raise BfvError {
  if secret_key.id != context.key_id() {
    raise ParameterMismatch
  }
  let base = context.key_base()
  let a = uniform_poly(base, source)
  let e = base.forward(embed(base, sample_error(base, source)))
  let b = base.neg(base.add(base.pointwise(a, secret_key.s), e))
  { id: context.key_id(), b, a, }
}

///|
/// Embed samples of magnitude at most 21. Every prime exceeds that except in
/// tiny test parameters, which are reported as a mismatch.
fn embed(
  base : @rns.RnsBase,
  values : FixedArray[Int32],
) -> @rns.RnsPoly raise BfvError {
  base.from_signed(values) catch {
    _ => raise ParameterMismatch
  }
}

///|
fn sample_error(
  base : @rns.RnsBase,
  source : @sample.RandomSource,
) -> FixedArray[Int32] raise BfvError {
  @sample.centered_binomial(source, base.degree()) catch {
    e => raise Random(e)
  }
}

///|
/// A uniform ring element. Uniform NTT values are uniform coefficients.
fn uniform_poly(
  base : @rns.RnsBase,
  source : @sample.RandomSource,
) -> @rns.RnsPoly raise BfvError {
  let limbs = []
  for i in 0..<base.size() {
    let ring = base.ring(i)
    let residues = @sample.uniform(
      source,
      base.degree(),
      ring.modulus().value(),
    ) catch {
      e => raise Random(e)
    }
    limbs.push(ring.from_residues(residues)) catch {
      _ => raise ParameterMismatch
    }
  }
  @rns.RnsPoly::from_limbs(limbs)
}
