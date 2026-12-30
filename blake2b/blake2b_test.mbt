///|
fn hex(bytes : Bytes) -> String {
  let digits = "0123456789abcdef"
  let out = StringBuilder()
  for b in bytes {
    let x = b.to_int()
    out.write_string(digits[x / 16:x / 16 + 1].to_owned())
    out.write_string(digits[x % 16:x % 16 + 1].to_owned())
  }
  out.to_string()
}

///|
test "digests match Python's hashlib.blake2b" {
  // hashlib.blake2b(bytes(i * 7 % 251 for i in range(n)), digest_size=32)
  let vectors = [
    (0, "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"),
    (1, "03170a2e7597b7b7e3d84c05391d139a62b157e78786d8c082f29dcf4c111314"),
    (127, "1bb3d24376d0b5840955e640c6a8a4830cd69af0b7ad71a409d2a30c6a374abb"),
    (128, "9101ed0a248b57efc0c6070cfbf9cf316c182d125ad6191c1f7783c3d32b6346"),
    (129, "60f5e954d1a1775362ffd0762ed37bbe101ed5e88896dd793f1a889786fb3132"),
    (255, "9399bcd4acec0cc0e9dec7267671a6f2e65568dc917afb54791da24523a71b32"),
    (256, "45d503f4fc344944eeff959e1e2234c47884011023598cadbd934f08d4265016"),
    (257, "4ad285edc2490602fd02d61df8008d95887039bade83dae8a1e207ae1cac33ac"),
  ]
  for v in vectors {
    let input = Bytes::makei(v.0, i => (i * 7 % 251).to_byte())
    assert_eq(hex(@blake2b.hash256(input)), v.1)
  }
}
