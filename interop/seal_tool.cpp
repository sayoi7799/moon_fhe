// Generates reference data with Microsoft SEAL. See interop/README.md.
#include "seal/seal.h"
#include "seal/util/ntt.h"
#include "seal/util/uintarithsmallmod.h"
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

int main(int argc, char **argv)
{
    std::string command = argc > 1 ? argv[1] : "";
    if (command == "ntt-vectors")
    {
        ntt_vectors();
        return 0;
    }
    std::cerr << "usage: seal_tool ntt-vectors\n";
    return 2;
}
