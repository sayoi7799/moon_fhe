///|
/// The exponent e such that replacing x with x^e rotates both rows of slots to
/// the left by `steps`, or to the right if it is negative.
fn rotation_exponent(degree : Int32, steps : Int32) -> Int32 raise BfvError {
  let row = degree / 2
  if steps <= -row || steps >= row {
    raise InvalidRotation(steps)
  }
  // The slots of a row belong to the powers of 3, which has order n/2.
  let count = if steps < 0 { row + steps } else { steps }
  let mut exponent = 1
  for _ in 0..<count {
    exponent = exponent * 3 % (2 * degree)
  }
  exponent
}

///|
/// Create keys for the given rotations, and for `rotate_columns` if `columns`
/// is true. By default there is a key for every power of two in both directions,
/// which is enough for all rotations but takes a lot of memory: 9 MB for degree
/// 4096 and 63 MB for 8192. Rotations with their own key are also faster.
pub fn GaloisKeys::generate(
  context : @params.Context,
  secret_key : SecretKey,
  source : @sample.RandomSource,
  steps? : Array[Int32],
  columns~ : Bool = true,
) -> GaloisKeys raise BfvError {
  if secret_key.id != context.key_id() {
    raise ParameterMismatch
  }
  let degree = context.params().degree()
  let steps = match steps {
    Some(steps) => steps
    None => {
      let powers = []
      for power = 1; power < degree / 2; power = power * 2 {
        powers.push(power)
        powers.push(-power)
      }
      powers
    }
  }
  let exponents = []
  for step in steps {
    exponents.push(rotation_exponent(degree, step))
  }
  if columns {
    exponents.push(2 * degree - 1)
  }
  let base = context.key_base()
  let secret = base.inverse(secret_key.s)
  let keys = Map([])
  for exponent in exponents {
    // Exponent 1 is the rotation by 0, which needs no key.
    if exponent == 1 || keys.contains(exponent) {
      continue
    }
    let target = base.forward(base.substitute(secret, exponent))
    keys[exponent] = KeySwitchKey::generate(context, secret_key, target, source)
  }
  { id: context.key_id(), keys, }
}

///|
/// Replace x with x^e in the encrypted message.
///
/// Doing so in both polynomials gives an encryption under s(x^e), and the key
/// turns that back into one under s.
fn substitute(
  context : @params.Context,
  a : Ciphertext,
  exponent : Int32,
  key : KeySwitchKey,
) -> Ciphertext raise BfvError {
  let base = context.data_base()
  guard a.polys is [c0, c1] else { raise CannotRotate(a.size()) }
  let (r0, r1) = key.switch(context, base.substitute(c1, exponent))
  finish(context, [base.add(base.substitute(c0, exponent), r0), r1])
}

///|
fn check_rotation(
  context : @params.Context,
  a : Ciphertext,
  galois_keys : GaloisKeys,
) -> Unit raise BfvError {
  a.check(context)
  if galois_keys.id != context.key_id() {
    raise ParameterMismatch
  }
  if a.size() != 2 {
    raise CannotRotate(a.size())
  }
}

///|
/// Rotate both rows of n/2 slots to the left by `steps`: slot i receives the
/// value of slot i + steps. Negative steps rotate to the right.
///
/// Without a key for exactly this rotation, it is put together from rotations by
/// powers of two, chosen as in SEAL. Each of them adds a little noise.
pub fn rotate_rows(
  context : @params.Context,
  a : Ciphertext,
  steps : Int32,
  galois_keys : GaloisKeys,
) -> Ciphertext raise BfvError {
  check_rotation(context, a, galois_keys)
  let degree = context.params().degree()
  let exponent = rotation_exponent(degree, steps)
  if steps == 0 {
    return a
  }
  if galois_keys.keys.get(exponent) is Some(key) {
    return substitute(context, a, exponent, key)
  }
  // Look up all keys first, so that a missing one costs no time.
  let plan = []
  for part in signed_powers(steps) {
    // A rotation by a whole row does nothing.
    if part.abs() == degree / 2 {
      continue
    }
    let exponent = rotation_exponent(degree, part)
    guard galois_keys.keys.get(exponent) is Some(key) else {
      raise MissingGaloisKey(Some(steps))
    }
    plan.push((exponent, key))
  }
  let mut result = a
  for step in plan {
    result = substitute(context, result, step.0, step.1)
  }
  result
}

///|
/// Exchange the two rows of slots.
pub fn rotate_columns(
  context : @params.Context,
  a : Ciphertext,
  galois_keys : GaloisKeys,
) -> Ciphertext raise BfvError {
  check_rotation(context, a, galois_keys)
  let exponent = 2 * context.params().degree() - 1
  guard galois_keys.keys.get(exponent) is Some(key) else {
    raise MissingGaloisKey(None)
  }
  substitute(context, a, exponent, key)
}

///|
/// Write an integer as a sum of powers of two with signs, smallest first, using
/// as few as possible (the non-adjacent form). For example, 7 = -1 + 8.
fn signed_powers(value : Int32) -> Array[Int32] {
  let sign = if value < 0 { -1 } else { 1 }
  let mut rest = value.abs()
  let mut power = 1
  let parts = []
  while rest > 0 {
    if rest % 2 == 1 {
      let digit = 2 - rest % 4
      parts.push(sign * digit * power)
      rest = rest - digit
    }
    rest = rest / 2
    power = power * 2
  }
  parts
}
