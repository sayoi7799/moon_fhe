///|
/// Rejection sampling keeps at least half of all candidates, so needing more
/// rounds than this has negligible probability for a sound source.
const MAX_ROUNDS : Int32 = 64

///|
/// `count` independent uniform integers in [0, bound), without modulo bias.
/// `bound` must be positive.
pub fn uniform(
  source : RandomSource,
  count : Int32,
  bound : UInt64,
) -> FixedArray[UInt64] raise RandomError {
  let bits = 64 - (bound - 1).clz()
  let width = if bits == 0 { 1 } else { (bits + 7) / 8 }
  let mask = if bits == 64 { 0xffffffffffffffffUL } else { (1UL << bits) - 1 }
  let out = FixedArray::make(count, 0UL)
  let mut filled = 0
  for round = 0; filled < count; round = round + 1 {
    if round == MAX_ROUNDS {
      raise NotRandom
    }
    let bytes = source.bytes((count - filled) * width)
    for offset = 0; offset < bytes.length(); offset = offset + width {
      let mut x = 0UL
      for i = width - 1; i >= 0; i = i - 1 {
        x = (x << 8) | bytes[offset + i].to_uint64()
      }
      x = x & mask
      if x < bound {
        out[filled] = x
        filled = filled + 1
      }
    }
  }
  out
}

///|
/// `count` independent uniform values from {-1, 0, 1}.
pub fn ternary(
  source : RandomSource,
  count : Int32,
) -> FixedArray[Int32] raise RandomError {
  let out = FixedArray::make(count, 0)
  let mut filled = 0
  for round = 0; filled < count; round = round + 1 {
    if round == MAX_ROUNDS {
      raise NotRandom
    }
    for byte in source.bytes(count - filled) {
      let x = byte.to_int()
      // 255 is a multiple of 3, so rejecting 255 removes the bias.
      if x < 255 {
        out[filled] = x % 3 - 1
        filled = filled + 1
      }
    }
  }
  out
}

///|
/// `count` samples of SEAL's default error distribution: the difference of two
/// 21-bit Hamming weights. Range [-21, 21], standard deviation sqrt(10.5).
pub fn centered_binomial(
  source : RandomSource,
  count : Int32,
) -> FixedArray[Int32] raise RandomError {
  let bytes = source.bytes(count * 6)
  FixedArray::makei(count, i => {
    let b = k => bytes[6 * i + k].to_int()
    let x = b(0) | (b(1) << 8) | ((b(2) & 0x1f) << 16)
    let y = b(3) | (b(4) << 8) | ((b(5) & 0x1f) << 16)
    x.popcnt() - y.popcnt()
  })
}
