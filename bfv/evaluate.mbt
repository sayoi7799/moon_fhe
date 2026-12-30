///|
fn Ciphertext::check(
  self : Ciphertext,
  context : @params.Context,
) -> Unit raise BfvError {
  if self.id != context.data_id() {
    raise ParameterMismatch
  }
}

///|
/// Every operation ends here, so that no transparent ciphertext gets out.
fn finish(
  context : @params.Context,
  polys : Array[@rns.RnsPoly],
) -> Ciphertext raise BfvError {
  if polys[1:].iter().all(poly => poly.is_zero()) {
    raise TransparentResult
  }
  { id: context.data_id(), polys, }
}

///|
/// Homomorphic addition: decrypts to the sum of the messages modulo t.
pub fn add(
  context : @params.Context,
  a : Ciphertext,
  b : Ciphertext,
) -> Ciphertext raise BfvError {
  a.check(context)
  b.check(context)
  let base = context.data_base()
  let (long, short) = if a.size() >= b.size() { (a, b) } else { (b, a) }
  finish(
    context,
    long.polys.mapi((i, poly) => {
      if i < short.size() {
        base.add(poly, short.polys[i])
      } else {
        poly
      }
    }),
  )
}

///|
pub fn negate(
  context : @params.Context,
  a : Ciphertext,
) -> Ciphertext raise BfvError {
  a.check(context)
  finish(context, a.polys.map(poly => context.data_base().neg(poly)))
}

///|
/// Homomorphic subtraction, a - b.
pub fn sub(
  context : @params.Context,
  a : Ciphertext,
  b : Ciphertext,
) -> Ciphertext raise BfvError {
  a.check(context)
  b.check(context)
  let base = context.data_base()
  let size = if a.size() >= b.size() { a.size() } else { b.size() }
  finish(
    context,
    Array::makei(size, i => {
      if i >= b.size() {
        a.polys[i]
      } else if i >= a.size() {
        base.neg(b.polys[i])
      } else {
        base.sub(a.polys[i], b.polys[i])
      }
    }),
  )
}

///|
/// Add a known message to an encrypted one. This adds no noise beyond rounding.
pub fn add_plain(
  context : @params.Context,
  a : Ciphertext,
  plaintext : Plaintext,
) -> Ciphertext raise BfvError {
  a.check(context)
  let scaled = scale_message(context, plaintext)
  let polys = a.polys.copy()
  polys[0] = context.data_base().add(polys[0], scaled)
  finish(context, polys)
}

///|
/// Subtract a known message from an encrypted one.
pub fn sub_plain(
  context : @params.Context,
  a : Ciphertext,
  plaintext : Plaintext,
) -> Ciphertext raise BfvError {
  a.check(context)
  let scaled = scale_message(context, plaintext)
  let polys = a.polys.copy()
  polys[0] = context.data_base().sub(polys[0], scaled)
  finish(context, polys)
}

///|
/// Multiply an encrypted polynomial by a known one, modulo x^n + 1 and t.
/// Raises `TransparentResult` when the plaintext is zero.
///
/// The noise is multiplied as well. Coefficients above t/2 are taken as
/// negative numbers, which keeps the factor small. (SEAL skips that step for
/// plaintexts with a single nonzero coefficient; the message is the same.)
pub fn mul_plain(
  context : @params.Context,
  a : Ciphertext,
  plaintext : Plaintext,
) -> Ciphertext raise BfvError {
  a.check(context)
  plaintext.validate(context)
  let base = context.data_base()
  let t = context.params().plain_modulus()
  // t has at most 32 bits, so centered values fit an Int.
  let centered = plaintext.coeffs.map(m => {
    if m >= (t + 1) / 2 {
      -(t - m).to_int()
    } else {
      m.to_int()
    }
  })
  let factor = base.forward(embed(base, centered))
  finish(
    context,
    a.polys.map(poly => base.inverse(base.pointwise(base.forward(poly), factor))),
  )
}
