///|
/// Small, SEAL default, plaintext, composite, power-of-two and extreme moduli.
let test_moduli : Array[UInt64] = [
  2, 3, 4, 17, 3329, 65537, 1032193, 0xffffee001, 0xffffc4001, 0x1ffffe0001, 0x7fffffd8001,
  0x7fffffc8001, 0xfffffffc001, 0xffffff6c001, 0xfffffebc001, 1000000, 0x1000000000000000,
  0x1fffffffffffffff,
]

///|
/// Random reduced operand; one in four sits at the top of the range.
fn operand(rng : @splitmix.RandomState, q : UInt64) -> UInt64 {
  let r = rng.next_uint64()
  if r % 4 == 0 {
    q - 1 - (r >> 2) % 2
  } else {
    r % q
  }
}

///|
test "modular operations match BigInt" {
  let rng = @splitmix.RandomState(seed=1)
  for q in test_moduli {
    let m = @modarith.Modulus::new(q)
    let big_q = @bigint.BigInt::from_uint64(q)
    for _ in 0..<300 {
      let a = operand(rng, q)
      let b = operand(rng, q)
      let x = @bigint.BigInt::from_uint64(a)
      let y = @bigint.BigInt::from_uint64(b)
      assert_eq(m.add(a, b), ((x + y) % big_q).to_uint64())
      assert_eq(m.sub(a, b), ((x + big_q - y) % big_q).to_uint64())
      assert_eq(m.neg(a), ((big_q - x) % big_q).to_uint64())
      assert_eq(m.mul(a, b), (x * y % big_q).to_uint64())
      let wide = rng.next_uint64()
      assert_eq(m.reduce(wide), wide % q)
    }
    assert_eq(m.reduce(0xffffffffffffffff), 0xffffffffffffffffUL % q)
  }
}

///|
test "pow matches BigInt" {
  let rng = @splitmix.RandomState(seed=2)
  for q in test_moduli {
    let m = @modarith.Modulus::new(q)
    for _ in 0..<10 {
      let a = operand(rng, q)
      let e = rng.next_uint64()
      let expected = @bigint.BigInt::from_uint64(a).pow(
        @bigint.BigInt::from_uint64(e),
        modulus=@bigint.BigInt::from_uint64(q),
      )
      assert_eq(m.pow(a, e), expected.to_uint64())
    }
    assert_eq(m.pow(q - 1, 0), 1)
  }
}

///|
test "inverse exists exactly for units" {
  for q in ([2, 3, 16, 97, 360] : Array[UInt64]) {
    let m = @modarith.Modulus::new(q)
    for a in 0UL..<q {
      let mut expected : UInt64? = None
      for x in 0UL..<q {
        if a * x % q == 1 {
          expected = Some(x)
        }
      }
      let actual = Some(m.inv(a)) catch { _ => None }
      assert_eq(actual, expected)
    }
  }
  let rng = @splitmix.RandomState(seed=3)
  for q in ([1032193, 0x1ffffe0001, 0xfffffebc001] : Array[UInt64]) {
    let m = @modarith.Modulus::new(q)
    for _ in 0..<100 {
      let a = 1UL + rng.next_uint64() % (q - 1)
      assert_eq(m.mul(a, m.inv(a)), 1)
    }
  }
}

///|
test "modulus range is enforced" {
  for q in ([0, 1, 0x2000000000000000, 0xffffffffffffffff] : Array[UInt64]) {
    let rejected = try {
      ignore(@modarith.Modulus::new(q))
      false
    } catch {
      InvalidModulus(v) => v == q
      _ => false
    }
    assert_true(rejected)
  }
  assert_eq(@modarith.Modulus::new(0x1fffffffffffffff).bit_count(), 61)
  assert_eq(@modarith.Modulus::new(2).bit_count(), 2)
}
