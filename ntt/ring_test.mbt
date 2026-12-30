///|
/// Default SEAL primes for degree 4096 (first three) and 8192.
let seal_primes : Array[UInt64] = [
  0xffffee001, 0xffffc4001, 0x1ffffe0001, 0x7fffffd8001, 0x7fffffc8001, 0xfffffffc001,
  0xffffff6c001, 0xfffffebc001,
]

///|
/// Random residues; one in four is q - 1 to stress the numeric bounds.
fn random_residues(
  rng : @splitmix.RandomState,
  degree : Int32,
  q : UInt64,
) -> FixedArray[UInt64] {
  FixedArray::makei(degree, _ => {
    let r = rng.next_uint64()
    if r % 4 == 0 {
      q - 1
    } else {
      r % q
    }
  })
}

///|
/// Product modulo x^n + 1 straight from the definition.
fn schoolbook(
  m : @modarith.Modulus,
  a : FixedArray[UInt64],
  b : FixedArray[UInt64],
) -> FixedArray[UInt64] {
  let n = a.length()
  let out = FixedArray::make(n, 0UL)
  for j in 0..<n {
    if b[j] == 0 {
      continue
    }
    for i in 0..<n {
      let p = m.mul(a[i], b[j])
      let k = i + j
      if k < n {
        out[k] = m.add(out[k], p)
      } else {
        out[k - n] = m.sub(out[k - n], p)
      }
    }
  }
  out
}

///|
test "forward transform matches SEAL 4.7.3" {
  // Output of `seal_tool ntt-vectors`; see interop/README.md.
  // (degree, prime, root, out[0], out[1], out[n-1], checksum)
  let vectors : Array[(Int32, UInt64, UInt64, UInt64, UInt64, UInt64, UInt64)] = [
    (
      4096, 68719403009, 24250113, 15859218603, 2666915291, 59761055711, 30024216610,
    ),
    (
      4096, 68719230977, 29008497, 67022170488, 31391314391, 60266130038, 63996534891,
    ),
    (
      4096, 137438822401, 8625844, 33258594737, 91686800595, 99060523265, 59009124847,
    ),
    (
      8192, 8796092858369, 1734247217, 1571993996437, 8715689483340, 502023461520,
      5054600196946,
    ),
    (
      8192, 8796092792833, 304486499, 2086238725236, 7582315668210, 2028554657827,
      8337424157666,
    ),
    (
      8192, 17592186028033, 331339694, 12033466715280, 11387084622119, 9544732607371,
      5570891437403,
    ),
    (
      8192, 17592185438209, 9366611238, 8327095858304, 3493097989169, 12292310482569,
      8298325186392,
    ),
    (
      8192, 17592184717313, 632352760, 12993148050236, 7045316366201, 6496669773562,
      13644888698928,
    ),
  ]
  for v in vectors {
    let (degree, q, root, first, second, last, checksum) = v
    let ring = @ntt.Ring::new(degree, q)
    let m = ring.modulus()
    assert_eq(m.minimal_root(2 * degree.to_uint64()), root)
    let input = FixedArray::makei(degree, i => {
      let x = i.to_uint64()
      (x * x * 31 + 7 * x + 5) % q
    })
    let poly = ring.from_residues(input)
    let output = ring.forward(poly)
    let values = output.to_residues()
    assert_eq(values[0], first)
    assert_eq(values[1], second)
    assert_eq(values[degree - 1], last)
    let mut sum = 0UL
    for x in values {
      sum = m.add(m.mul(sum, 3), x)
    }
    assert_eq(sum, checksum)
    assert_true(ring.inverse(output).to_residues() == input)
  }
}

///|
test "products match the schoolbook algorithm" {
  // 150 random pairs for each of the 8 primes: 1200 in total.
  let rng = @splitmix.RandomState(seed=10)
  for q in seal_primes {
    let ring = @ntt.Ring::new(32, q)
    for _ in 0..<150 {
      let a = random_residues(rng, 32, q)
      let b = random_residues(rng, 32, q)
      let product = ring.mul(ring.from_residues(a), ring.from_residues(b))
      assert_true(product.to_residues() == schoolbook(ring.modulus(), a, b))
    }
  }
}

///|
test "full-size products match the schoolbook algorithm" {
  // One factor is sparse to keep the quadratic check fast.
  let rng = @splitmix.RandomState(seed=11)
  for i, q in seal_primes {
    let degree = if i < 3 { 4096 } else { 8192 }
    let ring = @ntt.Ring::new(degree, q)
    let a = random_residues(rng, degree, q)
    let b = FixedArray::make(degree, 0UL)
    b[degree - 1] = q - 1
    for _ in 0..<3 {
      b[(rng.next_uint64() % degree.to_uint64()).to_int()] = rng.next_uint64() %
        q
    }
    let product = ring.mul(ring.from_residues(a), ring.from_residues(b))
    assert_true(product.to_residues() == schoolbook(ring.modulus(), a, b))
  }
}

///|
test "engines agree up to the 50-bit limit" {
  let rng = @splitmix.RandomState(seed=12)
  let primes : Array[(Int32, UInt64)] = [(8192, 0xfffffffc001)]
  for degree in ([2, 64, 2048] : Array[Int32]) {
    for q in @modarith.find_primes(65536, 50, 3) {
      primes.push((degree, q))
    }
    primes.push((degree, 65537))
  }
  for case in primes {
    let (degree, q) = case
    let ring = @ntt.Ring::new(degree, q)
    let reference = @ntt.ReferenceRing::new(degree, q)
    let inputs = [
      FixedArray::make(degree, 0UL),
      FixedArray::make(degree, q - 1),
      FixedArray::makei(degree, i => if i % 2 == 0 { 0 } else { q - 1 }),
      random_residues(rng, degree, q),
      random_residues(rng, degree, q),
    ]
    for input in inputs {
      let poly = ring.from_residues(input)
      let forward = input.copy()
      reference.forward(forward)
      assert_true(ring.forward(poly).to_residues() == forward)
      let inverse = input.copy()
      reference.inverse(inverse)
      assert_true(ring.inverse(poly).to_residues() == inverse)
      reference.inverse(forward)
      assert_true(forward == input)
    }
  }
}

///|
test "entry-wise operations match modular arithmetic" {
  let rng = @splitmix.RandomState(seed=13)
  let degree = 1024
  let primes = seal_primes + @modarith.find_primes(2048, 50, 2) + [12289]
  for q in primes {
    let ring = @ntt.Ring::new(degree, q)
    let m = ring.modulus()
    let a = random_residues(rng, degree, q)
    let b = random_residues(rng, degree, q)
    a[0] = 0
    b[0] = 0
    a[1] = 0
    b[2] = 0
    let x = ring.from_residues(a)
    let y = ring.from_residues(b)
    let scalar = rng.next_uint64()
    let w = m.reduce(scalar)
    let sum = ring.add(x, y).to_residues()
    let difference = ring.sub(x, y).to_residues()
    let negated = ring.neg(x).to_residues()
    let product = ring.pointwise(x, y).to_residues()
    let scaled = ring.scale(x, scalar).to_residues()
    for i in 0..<degree {
      assert_eq(sum[i], m.add(a[i], b[i]))
      assert_eq(difference[i], m.sub(a[i], b[i]))
      assert_eq(negated[i], m.neg(a[i]))
      assert_eq(product[i], m.mul(a[i], b[i]))
      assert_eq(scaled[i], m.mul(a[i], w))
    }
    // Operations must not modify their inputs.
    assert_true(x.to_residues() == a && y.to_residues() == b)
  }
}

///|
fn construction_error(degree : Int32, q : UInt64) -> @ntt.RingError? {
  try {
    ignore(@ntt.Ring::new(degree, q))
    None
  } catch {
    e => Some(e)
  }
}

///|
test "invalid rings are rejected" {
  for degree in ([-8, 0, 1, 6, 65536] : Array[Int32]) {
    assert_eq(construction_error(degree, 65537), Some(InvalidDegree(degree)))
  }
  // Zero, one, composite, wrong residue class, and longer than 50 bits.
  let long_prime = @modarith.find_primes(16, 51, 1)[0]
  for q in ([0, 1, 65, 19, long_prime] : Array[UInt64]) {
    assert_eq(construction_error(8, q), Some(UnsupportedModulus(q)))
  }
}

///|
test "invalid residues are rejected" {
  let ring = @ntt.Ring::new(8, 97)
  let short = try {
    ignore(ring.from_residues(FixedArray::make(7, 0)))
    None
  } catch {
    e => Some(e)
  }
  assert_eq(short, Some(LengthMismatch(expected=8, actual=7)))
  let data = FixedArray::make(8, 96UL)
  data[5] = 97
  let large = try {
    ignore(ring.from_residues(data))
    None
  } catch {
    e => Some(e)
  }
  assert_eq(large, Some(CoefficientOutOfRange(index=5, value=97)))
}
