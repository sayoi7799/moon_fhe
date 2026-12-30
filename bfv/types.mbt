///|
#derive(Debug, Eq)
pub(all) suberror BfvError {
  /// An object was created with other encryption parameters.
  ParameterMismatch
  /// A plaintext has more coefficients than the degree.
  PlaintextTooLong(length~ : Int32, degree~ : Int32)
  /// A plaintext coefficient is not below the plaintext modulus.
  PlaintextOutOfRange(index~ : Int32, value~ : UInt64)
  /// The noise has destroyed the message, or the secret key is not the one the
  /// ciphertext was encrypted for. No plaintext can be recovered.
  NoiseBudgetExhausted
  /// The random source failed.
  Random(@sample.RandomError)
}

///|
/// The secret polynomial, as NTT values modulo all primes.
struct SecretKey {
  id : @params.ParmsId
  s : @rns.RnsPoly
}

///|
/// An encryption of zero, (-(a*s + e), a), as NTT values modulo all primes.
struct PublicKey {
  id : @params.ParmsId
  b : @rns.RnsPoly
  a : @rns.RnsPoly
}

///|
/// A polynomial with coefficients modulo the plaintext modulus t.
#derive(Debug, Eq)
struct Plaintext {
  /// One entry for each power of x, up to the degree.
  coeffs : FixedArray[UInt64]
}

///|
/// Two or more polynomials c_0, c_1, ... in coefficient form. The message is
/// hidden in c_0 + c_1*s + c_2*s^2 + ...
struct Ciphertext {
  id : @params.ParmsId
  polys : Array[@rns.RnsPoly]
}

///|
/// Build a plaintext from the lowest coefficients; the rest are zero.
pub fn Plaintext::from_coeffs(
  context : @params.Context,
  coeffs : ArrayView[UInt64],
) -> Plaintext raise BfvError {
  let degree = context.params().degree()
  let t = context.params().plain_modulus()
  if coeffs.length() > degree {
    raise PlaintextTooLong(length=coeffs.length(), degree~)
  }
  for index, value in coeffs {
    if value >= t {
      raise PlaintextOutOfRange(index~, value~)
    }
  }
  let padded = FixedArray::make(degree, 0UL)
  for i, value in coeffs {
    padded[i] = value
  }
  { coeffs: padded, }
}

///|
/// All coefficients, lowest power first.
pub fn Plaintext::coeffs(self : Plaintext) -> FixedArray[UInt64] {
  self.coeffs.copy()
}

///|
/// Number of polynomials: 2 when fresh, 3 after a multiplication.
pub fn Ciphertext::size(self : Ciphertext) -> Int32 {
  self.polys.length()
}

///|
/// Residues of polynomial `poly` modulo prime number `prime`.
pub fn Ciphertext::residues(
  self : Ciphertext,
  poly : Int32,
  prime : Int32,
) -> FixedArray[UInt64] {
  self.polys[poly].limb(prime).to_residues()
}
