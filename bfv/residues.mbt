///|
/// Raw residues, for reading and writing files. A polynomial is one array of n
/// residues for each prime. `sealio` is the usual way to use these functions.
pub type Residues = Array[FixedArray[UInt64]]

///|
fn export_poly(poly : @rns.RnsPoly) -> Residues {
  Array::makei(poly.size(), i => poly.limb(i).to_residues())
}

///|
fn import_poly(
  base : @rns.RnsBase,
  residues : Residues,
) -> @rns.RnsPoly raise BfvError {
  if residues.length() != base.size() {
    raise MalformedResidues
  }
  let limbs = []
  for i, limb in residues {
    limbs.push(base.ring(i).from_residues(limb)) catch {
      _ => raise MalformedResidues
    }
  }
  @rns.RnsPoly::from_limbs(limbs)
}

///|
/// All polynomials in coefficient form, modulo the ciphertext primes.
pub fn Ciphertext::to_residues(self : Ciphertext) -> Array[Residues] {
  self.polys.map(export_poly)
}

///|
/// Checks the shape and the range of every residue. Whether the result decrypts
/// to anything meaningful cannot be known without the secret key.
pub fn Ciphertext::from_residues(
  context : @params.Context,
  polys : Array[Residues],
) -> Ciphertext raise BfvError {
  if polys.length() < 2 {
    raise MalformedResidues
  }
  if polys.length() > @params.MAX_CIPHERTEXT_SIZE {
    raise CiphertextTooLarge(polys.length())
  }
  let imported = []
  for poly in polys {
    imported.push(import_poly(context.data_base(), poly))
  }
  { id: context.data_id(), polys: imported, }
}

///|
/// The secret itself, as NTT values modulo all primes. Handle with care.
pub fn SecretKey::to_residues(self : SecretKey) -> Residues {
  export_poly(self.s)
}

///|
/// Raises `NotTernary` unless the data describes one polynomial with
/// coefficients -1, 0 and 1. This also catches damaged files.
pub fn SecretKey::from_residues(
  context : @params.Context,
  residues : Residues,
) -> SecretKey raise BfvError {
  let base = context.key_base()
  let s = import_poly(base, residues)
  let coefficients = base.inverse(s)
  let first = coefficients.limb(0).to_residues()
  let q = base.ring(0).modulus().value()
  let mut ternary = true
  let signed = first.map(x => {
    if x <= 1 {
      x.to_int()
    } else {
      ternary = ternary && x == q - 1
      -1
    }
  })
  if !ternary {
    raise NotTernary
  }
  // The other primes must describe the same polynomial.
  if !base.sub(coefficients, embed(base, signed)).is_zero() {
    raise NotTernary
  }
  { id: context.key_id(), s, }
}

///|
/// The two polynomials b and a, as NTT values modulo all primes.
pub fn PublicKey::to_residues(self : PublicKey) -> Array[Residues] {
  [export_poly(self.b), export_poly(self.a)]
}

///|
pub fn PublicKey::from_residues(
  context : @params.Context,
  polys : Array[Residues],
) -> PublicKey raise BfvError {
  let (b, a) = import_pair(context, polys)
  { id: context.key_id(), b, a, }
}

///|
/// One pair (b_j, a_j) for each ciphertext prime, as NTT values modulo all
/// primes.
pub fn RelinKeys::to_residues(self : RelinKeys) -> Array[Array[Residues]] {
  self.key.parts.map(part => [export_poly(part.0), export_poly(part.1)])
}

///|
pub fn RelinKeys::from_residues(
  context : @params.Context,
  parts : Array[Array[Residues]],
) -> RelinKeys raise BfvError {
  { id: context.key_id(), key: import_key(context, parts), }
}

///|
fn import_key(
  context : @params.Context,
  parts : Array[Array[Residues]],
) -> KeySwitchKey raise BfvError {
  if parts.length() != context.data_base().size() {
    raise MalformedResidues
  }
  let pairs = []
  for part in parts {
    pairs.push(import_pair(context, part))
  }
  { parts: pairs, }
}

///|
/// The exponents e for which there is a key, in ascending order.
pub fn GaloisKeys::exponents(self : GaloisKeys) -> Array[Int32] {
  let exponents = self.keys.keys().to_array()
  exponents.sort()
  exponents
}

///|
/// The key for one exponent, in the same form as `RelinKeys::to_residues`.
pub fn GaloisKeys::to_residues(
  self : GaloisKeys,
  exponent : Int32,
) -> Array[Array[Residues]]? {
  self.keys
  .get(exponent)
  .map(key => key.parts.map(part => [export_poly(part.0), export_poly(part.1)]))
}

///|
/// A set without keys, to be filled with `insert_residues`.
pub fn GaloisKeys::empty(context : @params.Context) -> GaloisKeys {
  { id: context.key_id(), keys: {}, }
}

///|
/// Add one key. The exponent must be odd and between 3 and 2n - 1.
pub fn GaloisKeys::insert_residues(
  self : GaloisKeys,
  context : @params.Context,
  exponent : Int32,
  parts : Array[Array[Residues]],
) -> Unit raise BfvError {
  if self.id != context.key_id() {
    raise ParameterMismatch
  }
  let order = 2 * context.params().degree()
  if exponent < 3 || exponent >= order || exponent % 2 == 0 {
    raise MalformedResidues
  }
  self.keys[exponent] = import_key(context, parts)
}

///|
fn import_pair(
  context : @params.Context,
  polys : Array[Residues],
) -> (@rns.RnsPoly, @rns.RnsPoly) raise BfvError {
  guard polys is [b, a] else { raise MalformedResidues }
  let base = context.key_base()
  (import_poly(base, b), import_poly(base, a))
}
