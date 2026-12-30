///|
test "conversion, scalar addition and signed embedding" {
  let rng = @splitmix.RandomState(seed=20)
  let degree = 512
  let primes = seal_primes + @modarith.find_primes(1024, 50, 2) + [12289]
  for q in primes {
    let ring = @ntt.Ring::new(degree, q)
    let m = ring.modulus()
    for p in primes {
      let other = @ntt.Ring::new(degree, p)
      let a = random_residues(rng, degree, p)
      // Values next to multiples of q are where a rounded quotient goes wrong.
      for i in 0..<100 {
        let near = q * (rng.next_uint64() % (p / q + 1)) + (i % 3).to_uint64()
        if near > 0 && near - 1 < p {
          a[i] = near - 1
        }
      }
      let converted = ring.convert(other.from_residues(a)).to_residues()
      for i in 0..<degree {
        assert_eq(converted[i], a[i] % q)
      }
    }
    let a = random_residues(rng, degree, q)
    for scalar in ([0, 1, q - 1, q, rng.next_uint64()] : Array[UInt64]) {
      let shifted = ring.add_scalar(ring.from_residues(a), scalar).to_residues()
      for i in 0..<degree {
        assert_eq(shifted[i], m.add(a[i], scalar % q))
      }
    }
    let signed = ring
      .from_signed(FixedArray::makei(degree, i => i - 256))
      .to_residues()
    for i in 0..<degree {
      assert_eq(m.add(signed[i], 256), i.to_uint64())
    }
  }
}
