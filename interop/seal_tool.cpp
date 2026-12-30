// Generates reference data with Microsoft SEAL. See interop/README.md.
#include "seal/seal.h"
#include "seal/util/ntt.h"
#include "seal/util/uintarithsmallmod.h"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace seal;

// For every default prime: the root, a few outputs, and a checksum over all
// outputs of the forward NTT of a[i] = (i^2 * 31 + 7i + 5) mod q.
static void ntt_vectors()
{
    for (std::size_t degree : { 4096, 8192 })
    {
        for (const Modulus &q : CoeffModulus::BFVDefault(degree))
        {
            int log_degree = util::get_power_of_two(degree);
            util::NTTTables tables(log_degree, q);
            std::vector<std::uint64_t> a(degree);
            for (std::uint64_t i = 0; i < degree; i++)
            {
                a[i] = (i * i * 31 + 7 * i + 5) % q.value();
            }
            util::ntt_negacyclic_harvey(a.data(), tables);
            std::uint64_t checksum = 0;
            for (std::uint64_t x : a)
            {
                checksum = util::multiply_uint_mod(checksum, 3, q);
                checksum = util::add_uint_mod(checksum, x, q);
            }
            std::cout << "(" << degree << ", " << q.value() << ", " << tables.get_root() << ", " << a[0] << ", "
                      << a[1] << ", " << a[degree - 1] << ", " << checksum << "),\n";
        }
    }
}

// Range of the fresh noise budget over 200 encryptions with new keys every 10.
static void fresh_noise()
{
    for (std::size_t degree : { 4096, 8192 })
    {
        EncryptionParameters parms(scheme_type::bfv);
        parms.set_poly_modulus_degree(degree);
        parms.set_coeff_modulus(CoeffModulus::BFVDefault(degree));
        parms.set_plain_modulus(PlainModulus::Batching(degree, 20));
        SEALContext context(parms);
        int low = 1000, high = 0;
        for (int round = 0; round < 20; round++)
        {
            KeyGenerator keygen(context);
            PublicKey public_key;
            keygen.create_public_key(public_key);
            Encryptor encryptor(context, public_key);
            Decryptor decryptor(context, keygen.secret_key());
            for (int i = 0; i < 10; i++)
            {
                Plaintext plain(degree);
                for (std::size_t j = 0; j < degree; j++)
                {
                    plain[j] = (j * j + i) % parms.plain_modulus().value();
                }
                Ciphertext encrypted;
                encryptor.encrypt(plain, encrypted);
                int budget = decryptor.invariant_noise_budget(encrypted);
                low = std::min(low, budget);
                high = std::max(high, budget);
            }
        }
        std::cout << degree << ": " << low << ".." << high << "\n";
    }
}

static SEALContext default_context(std::size_t degree)
{
    EncryptionParameters parms(scheme_type::bfv);
    parms.set_poly_modulus_degree(degree);
    parms.set_coeff_modulus(CoeffModulus::BFVDefault(degree));
    parms.set_plain_modulus(PlainModulus::Batching(degree, 20));
    return SEALContext(parms);
}

// Coefficients of the batch encoding of v[i] = (i^2 + 3i + 1) mod t.
static void batch_vectors()
{
    for (std::size_t degree : { 4096, 8192 })
    {
        SEALContext context = default_context(degree);
        const Modulus &t = context.key_context_data()->parms().plain_modulus();
        BatchEncoder encoder(context);
        std::vector<std::uint64_t> values(degree);
        for (std::uint64_t i = 0; i < degree; i++)
        {
            values[i] = (i * i + 3 * i + 1) % t.value();
        }
        Plaintext plain;
        encoder.encode(values, plain);
        std::uint64_t checksum = 0;
        for (std::size_t i = 0; i < degree; i++)
        {
            checksum = util::multiply_uint_mod(checksum, 3, t);
            checksum = util::add_uint_mod(checksum, plain[i], t);
        }
        std::cout << "(" << degree << ", " << plain[0] << ", " << plain[1] << ", " << plain[degree - 1] << ", "
                  << checksum << "),\n";
    }
}

// Noise budget after 16 additions, and after one plaintext multiplication.
static void evaluate_noise()
{
    for (std::size_t degree : { 4096, 8192 })
    {
        SEALContext context = default_context(degree);
        std::uint64_t t = context.key_context_data()->parms().plain_modulus().value();
        Evaluator evaluator(context);
        int low[2] = { 1000, 1000 }, high[2] = { 0, 0 };
        for (int round = 0; round < 40; round++)
        {
            KeyGenerator keygen(context);
            PublicKey public_key;
            keygen.create_public_key(public_key);
            Encryptor encryptor(context, public_key);
            Decryptor decryptor(context, keygen.secret_key());
            Plaintext plain(degree);
            for (std::uint64_t j = 0; j < degree; j++)
            {
                plain[j] = (j * j * j + 12345 * j + static_cast<std::uint64_t>(round)) % t;
            }
            Ciphertext encrypted, results[2];
            encryptor.encrypt(plain, encrypted);
            evaluator.multiply_plain(encrypted, plain, results[1]);
            results[0] = encrypted;
            for (int i = 1; i < 16; i++)
            {
                encryptor.encrypt(plain, encrypted);
                evaluator.add_inplace(results[0], encrypted);
            }
            for (int k = 0; k < 2; k++)
            {
                int budget = decryptor.invariant_noise_budget(results[k]);
                low[k] = std::min(low[k], budget);
                high[k] = std::max(high[k], budget);
            }
        }
        std::cout << degree << ": sum of 16 " << low[0] << ".." << high[0] << ", multiply_plain " << low[1] << ".."
                  << high[1] << "\n";
    }
}

// Noise budget after repeated squaring with relinearization.
static void multiply_noise()
{
    for (std::size_t degree : { 4096, 8192 })
    {
        SEALContext context = default_context(degree);
        std::uint64_t t = context.key_context_data()->parms().plain_modulus().value();
        Evaluator evaluator(context);
        std::vector<int> low(6, 1000), high(6, 0);
        for (int round = 0; round < 40; round++)
        {
            KeyGenerator keygen(context);
            PublicKey public_key;
            RelinKeys relin_keys;
            keygen.create_public_key(public_key);
            keygen.create_relin_keys(relin_keys);
            Encryptor encryptor(context, public_key);
            Decryptor decryptor(context, keygen.secret_key());
            Plaintext plain(degree);
            for (std::uint64_t j = 0; j < degree; j++)
            {
                plain[j] = (j * j * j + 12345 * j + static_cast<std::uint64_t>(round)) % t;
            }
            Ciphertext encrypted;
            encryptor.encrypt(plain, encrypted);
            for (std::size_t k = 0; k < low.size(); k++)
            {
                evaluator.square_inplace(encrypted);
                evaluator.relinearize_inplace(encrypted, relin_keys);
                int budget = decryptor.invariant_noise_budget(encrypted);
                low[k] = std::min(low[k], budget);
                high[k] = std::max(high[k], budget);
            }
        }
        std::cout << degree << ":";
        for (std::size_t k = 0; k < low.size(); k++)
        {
            std::cout << " " << low[k] << ".." << high[k];
        }
        std::cout << "\n";
    }
}

// The three commands below mirror interop/cli/main.mbt.

using Slots = std::vector<std::uint64_t>;

struct Session
{
    std::string dir;
    SEALContext context;
    BatchEncoder encoder;
    Evaluator evaluator;
    std::uint64_t t;

    Session(const std::string &directory, const EncryptionParameters &parms)
        : dir(directory), context(parms), encoder(context), evaluator(context), t(parms.plain_modulus().value())
    {}

    std::string path(const std::string &name) const
    {
        return dir + "/" + name + ".bin";
    }

    template <typename T>
    void save(const std::string &name, const T &object) const
    {
        std::ofstream file(path(name), std::ios::binary);
        file.exceptions(std::ios::failbit | std::ios::badbit);
        object.save(file, compr_mode_type::none);
    }

    template <typename T>
    T load(const std::string &name) const
    {
        std::ifstream file(path(name), std::ios::binary);
        T object;
        object.load(context, file);
        return object;
    }

    Slots values(const std::string &name) const
    {
        Slots result(encoder.slot_count());
        for (std::uint64_t i = 0; i < result.size(); i++)
        {
            result[i] = (name == "a" ? i * i + 3 * i + 1 : name == "b" ? 7 * i + 2 : 5 * i + 3) % t;
        }
        return result;
    }

    template <typename F>
    Slots slots(F f) const
    {
        Slots result(encoder.slot_count());
        for (std::size_t i = 0; i < result.size(); i++)
        {
            result[i] = f(i) % t;
        }
        return result;
    }

    void check(const std::string &name, const Ciphertext &encrypted, const Slots &expected) const
    {
        Decryptor decryptor(context, load<SecretKey>("secret_key"));
        if (decryptor.invariant_noise_budget(encrypted) == 0)
        {
            throw std::runtime_error(name + ": no noise budget left");
        }
        Plaintext plain;
        decryptor.decrypt(encrypted, plain);
        Slots actual;
        encoder.decode(plain, actual);
        if (actual != expected)
        {
            throw std::runtime_error(name + ": wrong decryption");
        }
    }
};

static EncryptionParameters load_parms(const std::string &dir)
{
    std::ifstream file(dir + "/params.bin", std::ios::binary);
    EncryptionParameters parms;
    parms.load(file);
    return parms;
}

static void make(const std::string &dir, std::size_t degree)
{
    SEALContext defaults = default_context(degree);
    EncryptionParameters parms = defaults.key_context_data()->parms();
    Session s(dir, parms);
    KeyGenerator keygen(s.context);
    PublicKey public_key;
    RelinKeys relin_keys;
    keygen.create_public_key(public_key);
    keygen.create_relin_keys(relin_keys);
    // Step 0 stands for exchanging the rows. Rotating by 3 has no key of its own
    // and must be split into -1 and 4.
    GaloisKeys galois_keys;
    keygen.create_galois_keys(std::vector<int>{ 1, -1, 4, -2, 0 }, galois_keys);
    Encryptor encryptor(s.context, public_key);
    Plaintext plain;
    Ciphertext a, b, product;
    s.encoder.encode(s.values("a"), plain);
    encryptor.encrypt(plain, a);
    s.encoder.encode(s.values("b"), plain);
    encryptor.encrypt(plain, b);
    s.encoder.encode(s.values("plain"), plain);
    s.evaluator.multiply(a, b, product);
    s.save("params", parms);
    s.save("secret_key", keygen.secret_key());
    s.save("public_key", public_key);
    s.save("relin_keys", relin_keys);
    s.save("galois_keys", galois_keys);
    s.save("a", a);
    s.save("b", b);
    s.save("plain", plain);
    s.save("product", product);
}

struct Result
{
    std::string name;
    Ciphertext encrypted;
    Slots expected;
};

static std::vector<Result> deterministic(const Session &s)
{
    Ciphertext a = s.load<Ciphertext>("a"), b = s.load<Ciphertext>("b"), product = s.load<Ciphertext>("product");
    Plaintext plain = s.load<Plaintext>("plain");
    RelinKeys relin_keys = s.load<RelinKeys>("relin_keys");
    GaloisKeys galois_keys = s.load<GaloisKeys>("galois_keys");
    Slots x = s.values("a"), y = s.values("b"), p = s.values("plain");
    std::uint64_t t = s.t;
    std::vector<Result> results;
    auto add = [&](const std::string &name, const Slots &expected) -> Ciphertext & {
        results.push_back({ name, Ciphertext(), expected });
        return results.back().encrypted;
    };
    s.evaluator.add(a, b, add("sum", s.slots([&](std::size_t i) { return x[i] + y[i]; })));
    s.evaluator.sub(a, b, add("difference", s.slots([&](std::size_t i) { return x[i] + t - y[i]; })));
    s.evaluator.negate(a, add("negated", s.slots([&](std::size_t i) { return t - x[i]; })));
    s.evaluator.add_plain(a, plain, add("add_plain", s.slots([&](std::size_t i) { return x[i] + p[i]; })));
    s.evaluator.sub_plain(a, plain, add("sub_plain", s.slots([&](std::size_t i) { return x[i] + t - p[i]; })));
    s.evaluator.multiply_plain(a, plain, add("mul_plain", s.slots([&](std::size_t i) { return x[i] * p[i]; })));
    s.evaluator.add(a, product, add("mixed_sum", s.slots([&](std::size_t i) { return x[i] + x[i] * y[i]; })));
    s.evaluator.relinearize(
        product, relin_keys, add("relinearized", s.slots([&](std::size_t i) { return x[i] * y[i]; })));
    std::size_t row = x.size() / 2;
    for (int steps : { 1, -2, 3 })
    {
        s.evaluator.rotate_rows(
            a, steps, galois_keys, add("rotated_" + std::to_string(steps), s.slots([&](std::size_t i) {
                return x[i / row * row + (i % row + row + static_cast<std::size_t>(steps)) % row];
            })));
    }
    s.evaluator.rotate_columns(
        a, galois_keys, add("columns", s.slots([&](std::size_t i) { return x[(i + row) % (2 * row)]; })));
    return results;
}

static void compute(const std::string &dir)
{
    Session s(dir, load_parms(dir));
    Slots x = s.values("a"), y = s.values("b");
    Slots xy = s.slots([&](std::size_t i) { return x[i] * y[i]; });
    Ciphertext a = s.load<Ciphertext>("a"), b = s.load<Ciphertext>("b");
    s.check("a", a, x);
    s.check("b", b, y);
    s.check("product", s.load<Ciphertext>("product"), xy);
    Plaintext plain = s.load<Plaintext>("plain");
    Slots decoded;
    s.encoder.decode(plain, decoded);
    if (decoded != s.values("plain"))
    {
        throw std::runtime_error("plain: wrong decoding");
    }
    for (const Result &result : deterministic(s))
    {
        s.save("out_" + result.name, result.encrypted);
    }
    Encryptor encryptor(s.context, s.load<PublicKey>("public_key"));
    Ciphertext encrypted, product, reduced;
    encryptor.encrypt(plain, encrypted);
    s.evaluator.multiply(a, b, product);
    s.evaluator.relinearize(product, s.load<RelinKeys>("relin_keys"), reduced);
    s.save("out_encrypted", encrypted);
    s.save("out_product", product);
    s.save("out_reduced", reduced);
}

static void verify(const std::string &dir)
{
    Session s(dir, load_parms(dir));
    int identical = 0;
    for (const Result &result : deterministic(s))
    {
        s.check(result.name, s.load<Ciphertext>("out_" + result.name), result.expected);
        std::ifstream file(s.path("out_" + result.name), std::ios::binary);
        std::ostringstream theirs, ours;
        theirs << file.rdbuf();
        result.encrypted.save(ours, compr_mode_type::none);
        if (theirs.str() != ours.str())
        {
            throw std::runtime_error(result.name + ": bytes differ");
        }
        identical++;
    }
    Slots x = s.values("a"), y = s.values("b");
    Slots xy = s.slots([&](std::size_t i) { return x[i] * y[i]; });
    s.check("encrypted", s.load<Ciphertext>("out_encrypted"), s.values("plain"));
    s.check("product", s.load<Ciphertext>("out_product"), xy);
    s.check("reduced", s.load<Ciphertext>("out_reduced"), xy);
    std::cout << "SEAL: " << identical + 3 << " results decrypted, " << identical << " byte-identical\n";
}

int main(int argc, char **argv)
{
    std::string command = argc > 1 ? argv[1] : "";
    if (command == "ntt-vectors")
    {
        ntt_vectors();
        return 0;
    }
    if (command == "fresh-noise")
    {
        fresh_noise();
        return 0;
    }
    if (command == "batch-vectors")
    {
        batch_vectors();
        return 0;
    }
    if (command == "evaluate-noise")
    {
        evaluate_noise();
        return 0;
    }
    if (command == "multiply-noise")
    {
        multiply_noise();
        return 0;
    }
    try
    {
        if (command == "make" && argc == 4)
        {
            make(argv[2], std::stoul(argv[3]));
            return 0;
        }
        if (command == "compute" && argc == 3)
        {
            compute(argv[2]);
            return 0;
        }
        if (command == "verify" && argc == 3)
        {
            verify(argv[2]);
            return 0;
        }
    }
    catch (const std::exception &e)
    {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
    std::cerr << "usage: seal_tool ntt-vectors | fresh-noise | batch-vectors | evaluate-noise | multiply-noise |\n"
                 "       make DIR 4096|8192 | compute DIR | verify DIR\n";
    return 2;
}
