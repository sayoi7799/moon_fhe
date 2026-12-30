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
    std::cerr << "usage: seal_tool ntt-vectors | fresh-noise\n";
    return 2;
}
