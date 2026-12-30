///|
let bfv_scheme : UInt64 = 1

///|
/// `EncryptionParameters::save`.
pub fn save_params(params : @params.Params) -> Bytes {
  write_file(writer => {
    writer.word(bfv_scheme, 1)
    writer.word(params.degree().to_uint64(), 8)
    let primes = params.coeff_modulus()
    writer.word(primes.length().to_uint64(), 8)
    for prime in primes {
      writer.object(() => writer.word(prime, 8))
    }
    writer.object(() => writer.word(params.plain_modulus(), 8))
  })
}

///|
/// `EncryptionParameters::load`, for BFV. Insecure parameters are rejected.
pub fn load_params(data : Bytes) -> @params.Params raise SealError {
  let (degree, primes, plain_modulus) = read_file(data, reader => {
    reader.expect("scheme", 1, bfv_scheme)
    let offset = reader.position
    let degree = reader.word(8)
    if degree > 32768 {
      raise InvalidField(name="poly_modulus_degree", offset~, value=degree)
    }
    let offset = reader.position
    let count = reader.word(8)
    // SEAL allows at most 64 primes.
    if count > 64 {
      raise InvalidField(name="coeff_modulus_size", offset~, value=count)
    }
    let primes = []
    for _ in 0..<count.to_int() {
      primes.push(reader.object(() => reader.word(8)))
    }
    let plain_modulus = reader.object(() => reader.word(8))
    (degree.to_int(), primes, plain_modulus)
  })
  @params.Params::new(degree, primes, plain_modulus) catch {
    e => raise Params(e)
  }
}

///|
/// `Plaintext::save`.
pub fn save_plaintext(plaintext : @bfv.Plaintext) -> Bytes {
  write_file(writer => {
    // An all-zero identifier marks coefficient form.
    for _ in 0..<4 {
      writer.word(0, 8)
    }
    let coeffs = plaintext.coeffs()
    writer.word(coeffs.length().to_uint64(), 8)
    writer.word(scale_one, 8)
    write_words(writer, [coeffs])
  })
}

///|
/// `Plaintext::load`, for plaintexts in coefficient form.
pub fn load_plaintext(
  context : @params.Context,
  data : Bytes,
) -> @bfv.Plaintext raise SealError {
  let coeffs = read_file(data, reader => {
    for _ in 0..<4 {
      reader.expect("parms_id", 8, 0)
    }
    let offset = reader.position
    let count = reader.word(8)
    if count > context.params().degree().to_uint64() {
      raise InvalidField(name="coeff_count", offset~, value=count)
    }
    reader.expect("scale", 8, scale_one)
    reader.object(() => {
      reader.expect("array size", 8, count)
      reader.words(count.to_int())
    })
  })
  @bfv.Plaintext::from_coeffs(context, coeffs[:]) catch {
    e => raise Contents(e)
  }
}

///|
/// An array object holding all words one after another.
fn write_words(writer : Writer, chunks : Array[FixedArray[UInt64]]) -> Unit {
  writer.object(() => {
    let count = chunks.fold(init=0, (sum, chunk) => sum + chunk.length())
    writer.word(count.to_uint64(), 8)
    for chunk in chunks {
      for word in chunk {
        writer.word(word, 8)
      }
    }
  })
}

///|
/// The members of a ciphertext, which public keys share.
fn write_polys(
  writer : Writer,
  id : @params.ParmsId,
  ntt_form : Bool,
  polys : Array[@bfv.Residues],
) -> Unit {
  let primes = polys[0].length()
  writer.id(id)
  writer.word(if ntt_form { 1 } else { 0 }, 1)
  writer.word(polys.length().to_uint64(), 8)
  writer.word(polys[0][0].length().to_uint64(), 8)
  writer.word(primes.to_uint64(), 8)
  writer.word(scale_one, 8)
  // The correction factor, which only BGV uses.
  writer.word(1, 8)
  write_words(writer, polys.flatten())
}

///|
fn read_polys(
  reader : Reader,
  degree : Int32,
  primes : Int32,
  id : @params.ParmsId,
  ntt_form : Bool,
) -> Array[@bfv.Residues] raise SealError {
  reader.expect_id(id)
  reader.expect("is_ntt_form", 1, if ntt_form { 1 } else { 0 })
  let offset = reader.position
  let size = reader.word(8)
  if size < 2 || size > @params.MAX_CIPHERTEXT_SIZE.to_uint64() {
    raise InvalidField(name="size", offset~, value=size)
  }
  reader.expect("poly_modulus_degree", 8, degree.to_uint64())
  reader.expect("coeff_modulus_size", 8, primes.to_uint64())
  reader.expect("scale", 8, scale_one)
  reader.expect("correction_factor", 8, 1)
  let size = size.to_int()
  let words_per_poly = degree * primes
  reader.object(() => {
    let offset = reader.position
    let count = reader.word(8)
    if size == 2 && count == words_per_poly.to_uint64() {
      raise Seeded
    }
    if count != (size * words_per_poly).to_uint64() {
      raise InvalidField(name="array size", offset~, value=count)
    }
    let polys = []
    for _ in 0..<size {
      let poly = []
      for _ in 0..<primes {
        poly.push(reader.words(degree))
      }
      polys.push(poly)
    }
    polys
  })
}

///|
/// `Ciphertext::save`.
pub fn save_ciphertext(
  context : @params.Context,
  ciphertext : @bfv.Ciphertext,
) -> Bytes {
  write_file(writer => {
    write_polys(writer, context.data_id(), false, ciphertext.to_residues())
  })
}

///|
/// `Ciphertext::load`, for ciphertexts at the first level.
pub fn load_ciphertext(
  context : @params.Context,
  data : Bytes,
) -> @bfv.Ciphertext raise SealError {
  let base = context.data_base()
  let polys = read_file(data, reader => {
    read_polys(reader, base.degree(), base.size(), context.data_id(), false)
  })
  @bfv.Ciphertext::from_residues(context, polys) catch {
    e => raise Contents(e)
  }
}

///|
/// `SecretKey::save`. The output is not encrypted in any way.
pub fn save_secret_key(
  context : @params.Context,
  secret_key : @bfv.SecretKey,
) -> Bytes {
  let residues = secret_key.to_residues()
  write_file(writer => {
    let base = context.key_base()
    writer.id(context.key_id())
    writer.word((base.degree() * base.size()).to_uint64(), 8)
    writer.word(scale_one, 8)
    write_words(writer, residues)
  })
}

///|
/// `SecretKey::load`.
pub fn load_secret_key(
  context : @params.Context,
  data : Bytes,
) -> @bfv.SecretKey raise SealError {
  let base = context.key_base()
  let count = (base.degree() * base.size()).to_uint64()
  let residues = read_file(data, reader => {
    reader.expect_id(context.key_id())
    reader.expect("coeff_count", 8, count)
    reader.expect("scale", 8, scale_one)
    reader.object(() => {
      reader.expect("array size", 8, count)
      let residues = []
      for _ in 0..<base.size() {
        residues.push(reader.words(base.degree()))
      }
      residues
    })
  })
  @bfv.SecretKey::from_residues(context, residues) catch {
    e => raise Contents(e)
  }
}

///|
/// `PublicKey::save`.
pub fn save_public_key(
  context : @params.Context,
  public_key : @bfv.PublicKey,
) -> Bytes {
  write_file(writer => {
    write_polys(writer, context.key_id(), true, public_key.to_residues())
  })
}

///|
fn read_key_pair(
  reader : Reader,
  context : @params.Context,
) -> Array[@bfv.Residues] raise SealError {
  let base = context.key_base()
  read_polys(reader, base.degree(), base.size(), context.key_id(), true)
}

///|
/// `PublicKey::load`.
pub fn load_public_key(
  context : @params.Context,
  data : Bytes,
) -> @bfv.PublicKey raise SealError {
  let polys = read_file(data, reader => read_key_pair(reader, context))
  @bfv.PublicKey::from_residues(context, polys) catch {
    e => raise Contents(e)
  }
}

///|
/// `RelinKeys::save`.
pub fn save_relin_keys(
  context : @params.Context,
  relin_keys : @bfv.RelinKeys,
) -> Bytes {
  let parts = relin_keys.to_residues()
  write_file(writer => {
    writer.id(context.key_id())
    // One power of the secret, s^2.
    writer.word(1, 8)
    writer.word(parts.length().to_uint64(), 8)
    for part in parts {
      writer.object(() => write_polys(writer, context.key_id(), true, part))
    }
  })
}

///|
/// `RelinKeys::load`.
pub fn load_relin_keys(
  context : @params.Context,
  data : Bytes,
) -> @bfv.RelinKeys raise SealError {
  let count = context.data_base().size()
  let parts = read_file(data, reader => {
    reader.expect_id(context.key_id())
    reader.expect("number of keys", 8, 1)
    reader.expect("key size", 8, count.to_uint64())
    let parts = []
    for _ in 0..<count {
      parts.push(reader.object(() => read_key_pair(reader, context)))
    }
    parts
  })
  @bfv.RelinKeys::from_residues(context, parts) catch {
    e => raise Contents(e)
  }
}

///|
/// `GaloisKeys::save`.
pub fn save_galois_keys(
  context : @params.Context,
  galois_keys : @bfv.GaloisKeys,
) -> Bytes {
  let degree = context.params().degree()
  write_file(writer => {
    writer.id(context.key_id())
    // There is a place for every odd exponent below 2n, most of them empty.
    writer.word(degree.to_uint64(), 8)
    for i in 0..<degree {
      match galois_keys.to_residues(2 * i + 1) {
        None => writer.word(0, 8)
        Some(parts) => {
          writer.word(parts.length().to_uint64(), 8)
          for part in parts {
            writer.object(() => {
              write_polys(writer, context.key_id(), true, part)
            })
          }
        }
      }
    }
  })
}

///|
/// `GaloisKeys::load`.
pub fn load_galois_keys(
  context : @params.Context,
  data : Bytes,
) -> @bfv.GaloisKeys raise SealError {
  let degree = context.params().degree()
  let count = context.data_base().size()
  let galois_keys = @bfv.GaloisKeys::empty(context)
  read_file(data, reader => {
    reader.expect_id(context.key_id())
    reader.expect("number of keys", 8, degree.to_uint64())
    for i in 0..<degree {
      let offset = reader.position
      let size = reader.word(8)
      if size == 0 {
        continue
      }
      // The first place belongs to x -> x, which needs no key.
      if size != count.to_uint64() || i == 0 {
        raise InvalidField(name="key size", offset~, value=size)
      }
      let parts = []
      for _ in 0..<count {
        parts.push(reader.object(() => read_key_pair(reader, context)))
      }
      galois_keys.insert_residues(context, 2 * i + 1, parts) catch {
        e => raise Contents(e)
      }
    }
  })
  galois_keys
}
