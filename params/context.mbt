///|
/// Validated parameters with everything precomputed from them.
///
/// There are two levels. Keys live modulo all primes; ciphertexts live modulo
/// all but the last, which is reserved for key switching.
struct Context {
  params : Params
  key_base : @rns.RnsBase
  data_base : @rns.RnsBase
  key_id : ParmsId
  data_id : ParmsId
  /// Built on first use; see `product_base`.
  mut product_base : @rns.RnsBase?
}

///|
/// Largest number of polynomials in a ciphertext, as in SEAL.
pub const MAX_CIPHERTEXT_SIZE : Int32 = 16

///|
pub fn Context::new(params : Params) -> Context raise ParamsError {
  let primes = params.coeff_modulus
  let count = primes.length()
  let key_base = @rns.RnsBase::new(params.degree, primes) catch {
    Ring(InvalidDegree(degree)) => raise UnsupportedDegree(degree)
    Ring(UnsupportedModulus(q)) | DuplicatePrime(q) =>
      raise InvalidCoeffModulus(q)
    _ => raise TooFewPrimes(count)
  }
  let data_base = key_base.drop_last() catch { _ => raise TooFewPrimes(count) }
  {
    params,
    key_base,
    data_base,
    key_id: params.parms_id(count),
    data_id: params.parms_id(count - 1),
    product_base: None,
  }
}

///|
pub fn Context::params(self : Context) -> Params {
  self.params
}

///|
/// All primes, used by keys.
pub fn Context::key_base(self : Context) -> @rns.RnsBase {
  self.key_base
}

///|
/// All primes but the last, used by ciphertexts.
pub fn Context::data_base(self : Context) -> @rns.RnsBase {
  self.data_base
}

///|
/// Primes whose product exceeds twice the magnitude of every coefficient in the
/// integer product of two ciphertexts, so that such a product can be computed
/// modulo these primes and recovered exactly.
pub fn Context::product_base(self : Context) -> @rns.RnsBase raise ParamsError {
  if self.product_base is Some(base) {
    return base
  }
  // A coefficient is a sum of at most MAX_CIPHERTEXT_SIZE / 2 * n products of
  // two numbers in [-q/2, q/2].
  let degree = self.params.degree
  let q = self.data_base.product()
  let bound = q * q * @bigint.BigInt::from_int(MAX_CIPHERTEXT_SIZE * degree)
  let bits = @ntt.MAX_NTT_MODULUS_BITS
  let count = bound.bit_length() / (bits - 1) + 1
  let factor = 2UL * degree.to_uint64()
  let base = @rns.RnsBase::new(
    degree,
    @modarith.find_primes(factor, bits, count),
  ) catch {
    _ => raise UnsupportedDegree(degree)
  }
  self.product_base = Some(base)
  base
}

///|
pub fn Context::key_id(self : Context) -> ParmsId {
  self.key_id
}

///|
pub fn Context::data_id(self : Context) -> ParmsId {
  self.data_id
}
