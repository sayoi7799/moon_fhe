///|
test "primality matches trial division" {
  for n in 0UL..<3000 {
    let mut expected = n >= 2
    for d = 2UL; d * d <= n; d = d + 1 {
      if n % d == 0 {
        expected = false
      }
    }
    assert_eq(@modarith.is_prime(n), expected)
  }
}

///|
test "primality rejects strong pseudoprimes" {
  // Carmichael numbers and the least strong pseudoprimes to the first 1, 2,
  // 3, 4, 5, 6, 7 and 9 prime bases.
  for
    n in (
      [
        561, 41041, 825265, 2047, 1373653, 25326001, 3215031751, 2152302898747, 3474749660383,
        341550071728321, 3825123056546413051,
      ] : Array[UInt64]) {
    if n >> 61 == 0 {
      assert_false(@modarith.is_prime(n))
    }
  }
  // 2^61 - 1 is a Mersenne prime.
  assert_true(@modarith.is_prime(0x1fffffffffffffff))
}

///|
test "prime search reproduces SEAL's batching modulus" {
  // PlainModulus::Batching(4096 and 8192, 20) in SEAL 4.7.3.
  assert_eq(@modarith.find_primes(8192, 20, 1), [1032193])
  assert_eq(@modarith.find_primes(16384, 20, 1), [1032193])
  let primes = @modarith.find_primes(16384, 44, 4)
  assert_eq(primes.length(), 4)
  for i, p in primes {
    assert_true(@modarith.is_prime(p))
    assert_eq(p % 16384, 1)
    assert_eq(p >> 43, 1)
    if i > 0 {
      assert_true(p < primes[i - 1])
    }
  }
}

///|
test "prime search reports exhaustion" {
  for
    args in (
      [(8192, 14, 5), (0, 20, 1), (8192, 62, 1), (1, 1, 1)] :
      Array[(UInt64, Int32, Int32)]) {
    let failed = try {
      ignore(@modarith.find_primes(args.0, args.1, args.2))
      false
    } catch {
      PrimeSearchFailed(..) => true
      _ => false
    }
    assert_true(failed)
  }
  // Every prime with 5 bits: 31, 29, 23, 19, 17.
  assert_eq(@modarith.find_primes(1, 5, 4), [31, 29, 23, 19])
}

///|
test "minimal root matches exhaustive search" {
  for
    case in (
      [(17, 16), (97, 32), (3329, 256), (257, 2)] : Array[(UInt64, UInt64)]) {
    let (q, order) = case
    let m = @modarith.Modulus::new(q)
    let mut expected = 2UL
    while m.pow(expected, order / 2) != q - 1 {
      expected = expected + 1
    }
    assert_eq(m.minimal_root(order), expected)
  }
}

///|
test "minimal root rejects impossible orders" {
  for case in ([(17, 32), (17, 6), (17, 1), (15, 2)] : Array[(UInt64, UInt64)]) {
    let m = @modarith.Modulus::new(case.0)
    let failed = try {
      ignore(m.minimal_root(case.1))
      false
    } catch {
      NoRootOfUnity(..) => true
      _ => false
    }
    assert_true(failed)
  }
}
