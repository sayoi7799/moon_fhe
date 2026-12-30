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
  /// The result would hold its message in the clear, because every polynomial
  /// but the first is zero. This happens when multiplying by zero or
  /// subtracting a ciphertext from itself.
  TransparentResult
  /// The product would have more than 16 polynomials. Relinearize first.
  CiphertextTooLarge(Int32)
  /// Relinearization keys cover ciphertexts of 2 or 3 polynomials only.
  CannotRelinearize(Int32)
  /// Rotations need ciphertexts of 2 polynomials. Relinearize first.
  CannotRotate(Int32)
  /// A rotation must move by less than n/2 slots.
  InvalidRotation(Int32)
  /// No key covers this rotation, directly or in steps of powers of two.
  /// `None` stands for exchanging the rows.
  MissingGaloisKey(Int32?)
  /// Imported data has the wrong shape, or a residue is not below its prime.
  MalformedResidues
  /// Imported data is no secret key: its coefficients are not all -1, 0 or 1.
  NotTernary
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
/// Lets anyone turn d * s', for one fixed secret s', into an encryption under s.
/// Entry j encrypts P * s' modulo the j-th ciphertext prime and zero modulo the
/// others, where P is the last prime. Everything is stored as NTT values.
priv struct KeySwitchKey {
  parts : Array[(@rns.RnsPoly, @rns.RnsPoly)]
}

///|
/// Public key material that brings a product back to two polynomials.
struct RelinKeys {
  id : @params.ParmsId
  /// Switches from s^2 to s.
  key : KeySwitchKey
}

///|
/// Public key material for rotating the slots of a batched ciphertext.
struct GaloisKeys {
  id : @params.ParmsId
  /// The key for x -> x^e switches from s(x^e) to s.
  keys : Map[Int32, KeySwitchKey]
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
/// Plaintexts carry no parameters, so every use checks them again.
fn Plaintext::validate(
  self : Plaintext,
  context : @params.Context,
) -> Unit raise BfvError {
  if self.coeffs.length() != context.params().degree() {
    raise ParameterMismatch
  }
  let t = context.params().plain_modulus()
  for index, value in self.coeffs {
    if value >= t {
      raise PlaintextOutOfRange(index~, value~)
    }
  }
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
