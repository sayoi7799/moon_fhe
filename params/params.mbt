///|
/// Errors raised when parameters are rejected.
#derive(Debug, Eq)
pub(all) suberror ParamsError {
  /// Only degrees 4096 and 8192 are supported.
  UnsupportedDegree(Int32)
  /// At least two primes are needed; the last one is reserved for key
  /// switching and never appears in ciphertexts.
  TooFewPrimes(Int32)
  /// The modulus is too long for 128-bit security at this degree.
  Insecure(degree~ : Int32, bits~ : Int32, max_bits~ : Int32)
  /// A prime is repeated, composite, longer than 50 bits, or not 1 modulo
  /// twice the degree.
  InvalidCoeffModulus(UInt64)
  /// The plaintext modulus must be at least 2, at most 32 bits long, and
  /// smaller than every prime of the coefficient modulus.
  InvalidPlainModulus(UInt64)
  /// No prime of this length, at most 32 bits, supports batching.
  NoBatchingModulus(degree~ : Int32, bits~ : Int32)
}

///|
/// BFV encryption parameters.
#derive(Debug, Eq)
struct Params {
  degree : Int32
  coeff_modulus : Array[UInt64]
  plain_modulus : UInt64
}

///|
/// Longest coefficient modulus with 128-bit classical security for a ternary
/// secret, from the Homomorphic Encryption Standard.
pub fn max_modulus_bits(degree : Int32) -> Int32 raise ParamsError {
  match degree {
    4096 => 109
    8192 => 218
    _ => raise UnsupportedDegree(degree)
  }
}

///|
/// Checks that hold for test parameters as well.
fn Params::checked(
  degree : Int32,
  coeff_modulus : Array[UInt64],
  plain_modulus : UInt64,
) -> Params raise ParamsError {
  if degree < 2 {
    raise UnsupportedDegree(degree)
  }
  if coeff_modulus.length() < 2 {
    raise TooFewPrimes(coeff_modulus.length())
  }
  for i, q in coeff_modulus {
    if plain_modulus >= q {
      raise InvalidPlainModulus(plain_modulus)
    }
    let supported = q >> @ntt.MAX_NTT_MODULUS_BITS == 0 &&
      q % (2UL * degree.to_uint64()) == 1 &&
      (@modarith.is_prime(q) catch { _ => false })
    if !supported || coeff_modulus[:i].contains(q) {
      raise InvalidCoeffModulus(q)
    }
  }
  if plain_modulus < 2 || plain_modulus >> 32 != 0 {
    raise InvalidPlainModulus(plain_modulus)
  }
  { degree, coeff_modulus: coeff_modulus.copy(), plain_modulus, }
}

///|
/// Custom parameters. Anything below 128-bit security is rejected.
pub fn Params::new(
  degree : Int32,
  coeff_modulus : Array[UInt64],
  plain_modulus : UInt64,
) -> Params raise ParamsError {
  let max_bits = max_modulus_bits(degree)
  let mut product = @bigint.BigInt::from_int(1)
  for q in coeff_modulus {
    product = product * @bigint.BigInt::from_uint64(q)
  }
  let bits = product.bit_length()
  if bits > max_bits {
    raise Insecure(degree~, bits~, max_bits~)
  }
  Params::checked(degree, coeff_modulus, plain_modulus)
}

///|
/// SEAL's default 128-bit parameters. The plaintext modulus defaults to the
/// 20-bit prime that `PlainModulus::Batching(degree, 20)` selects.
pub fn Params::seal_default(
  degree : Int32,
  plain_modulus~ : UInt64 = 1032193,
) -> Params raise ParamsError {
  let coeff_modulus : Array[UInt64] = match degree {
    4096 => [0xffffee001, 0xffffc4001, 0x1ffffe0001]
    8192 =>
      [
        0x7fffffd8001, 0x7fffffc8001, 0xfffffffc001, 0xffffff6c001, 0xfffffebc001,
      ]
    _ => raise UnsupportedDegree(degree)
  }
  Params::new(degree, coeff_modulus, plain_modulus)
}

///|
/// The largest prime of the given length that supports batching: the plaintext
/// space then holds `degree` independent integers. Same choice as SEAL's
/// `PlainModulus::Batching`.
pub fn batching_plain_modulus(
  degree : Int32,
  bits : Int32,
) -> UInt64 raise ParamsError {
  ignore(max_modulus_bits(degree))
  if bits > 32 {
    raise NoBatchingModulus(degree~, bits~)
  }
  let primes = @modarith.find_primes(2 * degree.to_uint64(), bits, 1) catch {
    _ => raise NoBatchingModulus(degree~, bits~)
  }
  primes[0]
}

///|
/// Parameters without any security check, for fast tests with tiny degrees.
/// Data encrypted with them is NOT protected.
pub fn Params::insecure_for_testing(
  degree : Int32,
  coeff_modulus : Array[UInt64],
  plain_modulus : UInt64,
) -> Params raise ParamsError {
  Params::checked(degree, coeff_modulus, plain_modulus)
}

///|
pub fn Params::degree(self : Params) -> Int32 {
  self.degree
}

///|
pub fn Params::coeff_modulus(self : Params) -> Array[UInt64] {
  self.coeff_modulus.copy()
}

///|
pub fn Params::plain_modulus(self : Params) -> UInt64 {
  self.plain_modulus
}

///|
/// Identifies the parameters an object was created with, as SEAL's parms_id.
#derive(Debug, Eq)
struct ParmsId {
  bytes : Bytes
}

///|
/// The 32 bytes as SEAL serializes them.
pub fn ParmsId::to_bytes(self : ParmsId) -> Bytes {
  self.bytes
}

///|
/// Hash of (scheme, degree, primes, plaintext modulus) as 64-bit little-endian
/// words, using only the first `prime_count` primes.
fn Params::parms_id(self : Params, prime_count : Int32) -> ParmsId {
  let bfv_scheme = 1UL
  let words = [bfv_scheme, self.degree.to_uint64()]
  for q in self.coeff_modulus[:prime_count] {
    words.push(q)
  }
  words.push(self.plain_modulus)
  let input = Bytes::makei(words.length() * 8, i => {
    ((words[i / 8] >> (i % 8 * 8)) & 0xff).to_byte()
  })
  { bytes: @blake2b.hash256(input), }
}
