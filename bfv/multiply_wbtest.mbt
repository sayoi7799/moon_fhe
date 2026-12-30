///|
/// Centered coefficients of a polynomial modulo q.
fn centered(
  context : @params.Context,
  poly : @rns.RnsPoly,
) -> FixedArray[@bigint.BigInt] {
  let q = context.data_base().product()
  context.data_base().compose(poly).map(x => if x * 2N > q { x - q } else { x })
}

///|
/// The definition: schoolbook products over the integers, then round(t*x/q),
/// computed as floor((2*t*x + q) / (2*q)).
fn schoolbook(
  context : @params.Context,
  a : Ciphertext,
  b : Ciphertext,
) -> Array[FixedArray[@bigint.BigInt]] {
  let n = context.params().degree()
  let q = context.data_base().product()
  let t = @bigint.BigInt::from_uint64(context.params().plain_modulus())
  let x = a.polys.map(poly => centered(context, poly))
  let y = b.polys.map(poly => centered(context, poly))
  Array::makei(x.length() + y.length() - 1, k => {
    let sum = FixedArray::make(n, 0N)
    for i in 0..<x.length() {
      for j in 0..<y.length() {
        if i + j != k {
          continue
        }
        for u in 0..<n {
          for v in 0..<n {
            let term = x[i][u] * y[j][v]
            if u + v < n {
              sum[u + v] = sum[u + v] + term
            } else {
              sum[u + v - n] = sum[u + v - n] - term
            }
          }
        }
      }
    }
    sum.map(c => {
      let numerator = 2N * t * c + q
      let residue = (numerator % (2N * q) + 2N * q) % (2N * q)
      let rounded = (numerator - residue) / (2N * q)
      (rounded % q + q) % q
    })
  })
}

///|
/// Arbitrary ring elements; multiplication does not depend on their being
/// encryptions. Mode 0 is random, mode 1 has only the extremes +-(q-1)/2.
fn arbitrary(
  context : @params.Context,
  rng : @splitmix.RandomState,
  size : Int32,
  mode : Int32,
) -> Ciphertext raise {
  let base = context.data_base()
  let q = base.product()
  let polys = []
  for _ in 0..<size {
    let same_sign = rng.next_uint64() % 2 == 0
    let values = FixedArray::makei(base.degree(), _ => {
      let mut x = 0N
      for _ in 0..<4 {
        x = (x << 64) + @bigint.BigInt::from_uint64(rng.next_uint64())
      }
      if mode == 0 {
        x % q
      } else if same_sign || x % 2N == 0N {
        q >> 1
      } else {
        (q >> 1) + 1N
      }
    })
    polys.push(base.decompose(values))
  }
  { id: context.data_id(), polys, }
}

///|
test "multiplication equals the schoolbook definition" {
  let rng = @splitmix.RandomState(seed=80)
  for
    case in (
      [(8, 30, 2), (16, 45, 257), (16, 50, 0xffffffff), (32, 44, 1032193)] :
      Array[(Int32, Int32, UInt64)]) {
    let (degree, bits, t) = case
    for count in 2..<6 {
      if t >> (bits - 1) != 0 {
        continue
      }
      let primes = @modarith.find_primes(2 * degree.to_uint64(), bits, count)
      let context = @params.Context::new(
        @params.Params::insecure_for_testing(degree, primes, t),
      )
      for sizes in [(2, 2, 0), (2, 2, 1), (3, 2, 0), (3, 3, 1)] {
        let a = arbitrary(context, rng, sizes.0, sizes.2)
        let b = arbitrary(context, rng, sizes.1, sizes.2)
        let actual = multiply(context, a, b).polys.map(poly => {
          context.data_base().compose(poly)
        })
        assert_true(actual == schoolbook(context, a, b))
        let square = multiply(context, a, a).polys.map(poly => {
          context.data_base().compose(poly)
        })
        assert_true(square == schoolbook(context, a, a))
      }
    }
  }
}

///|
test "auxiliary primes cover the worst case" {
  for degree in [4096, 8192] {
    let context = @params.Context::new(@params.Params::seal_default(degree))
    let q = context.data_base().product()
    let largest = @bigint.BigInt::from_int(8 * degree) * (q >> 1) * (q >> 1)
    assert_true(context.product_base().product() > 2N * largest)
  }
}
