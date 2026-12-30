// Generates reference data with Microsoft SEAL. See interop/README.md.
#include "seal/seal.h"
#include "seal/util/ntt.h"
#include "seal/util/uintarithsmallmod.h"
#include <algorithm>
#include <iostream>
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
    std::cerr << "usage: seal_tool ntt-vectors | fresh-noise | batch-vectors | evaluate-noise | multiply-noise\n";
    return 2;
}
