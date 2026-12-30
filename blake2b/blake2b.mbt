///|
/// BLAKE2b initialization vector (RFC 7693, section 2.6).
let iv : FixedArray[UInt64] = [
  0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
  0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
]

///|
/// Message schedule (RFC 7693, section 2.7).
let sigma : FixedArray[FixedArray[Int32]] = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
]

///|
fn rotate_right(x : UInt64, n : Int32) -> UInt64 {
  (x >> n) | (x << (64 - n))
}

///|
fn mix(
  v : FixedArray[UInt64],
  a : Int32,
  b : Int32,
  c : Int32,
  d : Int32,
  x : UInt64,
  y : UInt64,
) -> Unit {
  v[a] = v[a] + v[b] + x
  v[d] = rotate_right(v[d] ^ v[a], 32)
  v[c] = v[c] + v[d]
  v[b] = rotate_right(v[b] ^ v[c], 24)
  v[a] = v[a] + v[b] + y
  v[d] = rotate_right(v[d] ^ v[a], 16)
  v[c] = v[c] + v[d]
  v[b] = rotate_right(v[b] ^ v[c], 63)
}

///|
fn compress(
  h : FixedArray[UInt64],
  block : FixedArray[UInt64],
  counter : Int32,
  last : Bool,
) -> Unit {
  let v = FixedArray::makei(16, i => if i < 8 { h[i] } else { iv[i - 8] })
  v[12] = v[12] ^ counter.to_uint64()
  if last {
    v[14] = v[14].lnot()
  }
  for round = 0; round < 12; round = round + 1 {
    let s = sigma[round % 10]
    mix(v, 0, 4, 8, 12, block[s[0]], block[s[1]])
    mix(v, 1, 5, 9, 13, block[s[2]], block[s[3]])
    mix(v, 2, 6, 10, 14, block[s[4]], block[s[5]])
    mix(v, 3, 7, 11, 15, block[s[6]], block[s[7]])
    mix(v, 0, 5, 10, 15, block[s[8]], block[s[9]])
    mix(v, 1, 6, 11, 12, block[s[10]], block[s[11]])
    mix(v, 2, 7, 8, 13, block[s[12]], block[s[13]])
    mix(v, 3, 4, 9, 14, block[s[14]], block[s[15]])
  }
  for i = 0; i < 8; i = i + 1 {
    h[i] = h[i] ^ v[i] ^ v[i + 8]
  }
}

///|
/// Unkeyed BLAKE2b with a 32-byte digest.
pub fn hash256(data : Bytes) -> Bytes {
  let h = iv.copy()
  // Parameter block: digest length 32, no key, fanout 1, depth 1.
  h[0] = h[0] ^ 0x01010020
  let length = data.length()
  let mut offset = 0
  while true {
    let block = FixedArray::make(16, 0UL)
    let end = if length - offset > 128 { offset + 128 } else { length }
    for i = offset; i < end; i = i + 1 {
      let k = i - offset
      block[k / 8] = block[k / 8] | (data[i].to_uint64() << (k % 8 * 8))
    }
    let last = end == length
    compress(h, block, end, last)
    if last {
      break
    }
    offset = end
  }
  Bytes::makei(32, i => ((h[i / 8] >> (i % 8 * 8)) & 0xff).to_byte())
}
