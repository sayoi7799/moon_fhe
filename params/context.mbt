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
}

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
pub fn Context::key_id(self : Context) -> ParmsId {
  self.key_id
}

///|
pub fn Context::data_id(self : Context) -> ParmsId {
  self.data_id
}
