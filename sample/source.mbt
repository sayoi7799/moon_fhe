///|
/// Failures of a random source. There is never a fallback to a weaker one.
#derive(Debug, Eq)
pub(all) suberror RandomError {
  /// The platform has no secure random source, as is always the case on
  /// wasm-gc. Pass one in with `RandomSource::from_function`.
  Unavailable
  /// The source returned the wrong number of bytes.
  WrongLength(expected~ : Int32, actual~ : Int32)
  /// The output is so far from uniform that sampling cannot finish.
  NotRandom
  /// A caller-provided source failed for its own reason.
  Failed(String)
}

///|
/// Where random bytes come from.
struct RandomSource {
  generate : (Int32) -> Bytes raise RandomError
}

///|
/// The operating system's or browser's secure random source.
pub fn RandomSource::system() -> RandomSource {
  {
    generate: n => {
      guard @env.rand(n) is Some(bytes) else { raise Unavailable }
      bytes
    },
  }
}

///|
/// A source provided by the caller. `generate(n)` must return exactly n bytes
/// from a cryptographically secure generator and never repeat its output.
pub fn RandomSource::from_function(
  generate : (Int32) -> Bytes raise RandomError,
) -> RandomSource {
  { generate, }
}

///|
/// A reproducible stream, SHA-256(seed || counter), for tests ONLY. Anyone who
/// knows the 64-bit seed can recompute every key and all encryption noise.
pub fn RandomSource::insecure_seeded_for_testing(seed : UInt64) -> RandomSource {
  let mut counter = 0UL
  {
    generate: n => {
      let out = FixedArray::make(n, b'\x00')
      for offset = 0; offset < n; offset = offset + 32 {
        let words = [seed, counter]
        counter = counter + 1
        let input = Bytes::makei(16, i => {
          ((words[i / 8] >> (i % 8 * 8)) & 0xff).to_byte()
        })
        let block = @sha256.sum256(input)
        for i = 0; i < 32 && offset + i < n; i = i + 1 {
          out[offset + i] = block[i]
        }
      }
      Bytes::from_array(out)
    },
  }
}

///|
pub fn RandomSource::bytes(
  self : RandomSource,
  n : Int32,
) -> Bytes raise RandomError {
  let out = (self.generate)(n)
  if out.length() != n {
    raise WrongLength(expected=n, actual=out.length())
  }
  out
}
