///|
/// Homomorphic multiplication: decrypts to the product of the messages modulo
/// x^n + 1 and t. Two fresh ciphertexts give one with three polynomials;
/// `relinearize` brings it back to two.
///
/// This is the exact version. With coefficients taken from (-q/2, q/2], it
/// computes the products over the integers and then round(t * x / q). The
/// integers have up to about 370 bits, so the products are computed modulo
/// enough auxiliary primes and put together with the Chinese remainder theorem.
pub fn multiply(
  context : @params.Context,
  a : Ciphertext,
  b : Ciphertext,
) -> Ciphertext raise BfvError {
  a.check(context)
  b.check(context)
  let size = a.size() + b.size() - 1
  if size > @params.MAX_CIPHERTEXT_SIZE {
    raise CiphertextTooLarge(size)
  }
  let wide = context.product_base() catch { _ => raise ParameterMismatch }
  let x = a.polys.map(poly => lift_centered(context, wide, poly))
  let y = if physical_equal(a, b) {
    x
  } else {
    b.polys.map(poly => lift_centered(context, wide, poly))
  }
  let polys = Array::makei(size, k => {
    let mut sum : @rns.RnsPoly? = None
    for i in 0..<x.length() {
      let j = k - i
      if j >= 0 && j < y.length() {
        let product = wide.pointwise(x[i], y[j])
        sum = match sum {
          None => Some(product)
          Some(previous) => Some(wide.add(previous, product))
        }
      }
    }
    // Every k below the size has at least one pair.
    scale_down(context, wide, sum.unwrap())
  })
  finish(context, polys)
}

///|
/// Move a polynomial from residues in [0, q) to the wide base, centered around
/// zero, and transform it.
fn lift_centered(
  context : @params.Context,
  wide : @rns.RnsBase,
  poly : @rns.RnsPoly,
) -> @rns.RnsPoly raise BfvError {
  let q = context.data_base().product()
  let half = q >> 1
  let centered = context
    .data_base()
    .compose(poly)
    .map(x => if x > half { x - q } else { x })
  wide.forward(wide.decompose(centered) catch { _ => raise ParameterMismatch })
}

///|
/// round(t * x / q) modulo q, for the integer polynomial x that the wide base
/// represents. q is odd, so there are no ties.
fn scale_down(
  context : @params.Context,
  wide : @rns.RnsBase,
  product : @rns.RnsPoly,
) -> @rns.RnsPoly raise BfvError {
  let q = context.data_base().product()
  let half = q >> 1
  let t = @bigint.BigInt::from_uint64(context.params().plain_modulus())
  let wide_product = wide.product()
  let wide_half = wide_product >> 1
  let scaled = wide
    .compose(wide.inverse(product))
    .map(x => {
      // Division truncates towards zero, so round the magnitude.
      if x > wide_half {
        -(((wide_product - x) * t + half) / q)
      } else {
        (x * t + half) / q
      }
    })
  context.data_base().decompose(scaled) catch {
    _ => raise ParameterMismatch
  }
}
