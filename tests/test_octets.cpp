#include <iostream>
#include <vector>
#include "pare-feu/erreurs.hpp"
#include "pare-feu/octets.hpp"

namespace {

int echecs = 0;

void verifier(bool condition, const char* description, int ligne)
{
    if (!condition) {
        std::cerr << "ECHEC (ligne " << ligne << ") : " << description << '\n';
        ++echecs;
    }
}

#define CHECK(cond) verifier((cond), #cond, __LINE__)
#define CHECK_THROWS(expr)                                              \
    do {                                                                \
        bool leve = false;                                              \
        try { (void)(expr); }                                           \
        catch (const zfw::ErreurAnalyse&) { leve = true; }              \
        verifier(leve, #expr " devrait lever ErreurAnalyse", __LINE__); \
    } while (0)

}  // namespace

int main()
{
    using zfw::Octet;

    // Lecture normale, ordre réseau
    {
        const std::vector<Octet> d = {0x12, 0x34, 0xDE, 0xAD, 0xBE, 0xEF, 0x7F};
        zfw::ByteReader r(d);
        CHECK(r.lireU16() == 0x1234);
        CHECK(r.lireU32() == 0xDEADBEEFu);
        CHECK(r.lireU8() == 0x7F);
        CHECK(r.fini());
    }

    // Lecture exacte jusqu'à la fin, puis dépassement d'un octet
    {
        const std::vector<Octet> d = {1, 2};
        zfw::ByteReader r(d);
        CHECK(r.lireU16() == 0x0102);
        CHECK_THROWS(r.lireU8());
    }

    // Tampon vide
    {
        const std::vector<Octet> vide;
        zfw::ByteReader r(vide);
        CHECK(r.fini());
        CHECK_THROWS(r.lireU8());
        CHECK_THROWS(r.lireU16());
        CHECK_THROWS(r.lireU32());
    }

    // Taille énorme : ne doit pas déborder ni planter
    {
        const std::vector<Octet> d = {1, 2, 3};
        zfw::ByteReader r(d);
        CHECK_THROWS(r.sauter(static_cast<std::size_t>(-1)));
        CHECK_THROWS(r.lireOctets(static_cast<std::size_t>(-1)));
        CHECK(r.position() == 0);  // rien n'a bougé après l'échec
    }

    // Sous-lecteur borné
    {
        const std::vector<Octet> d = {1, 2, 3, 4, 5};
        zfw::ByteReader r(d);
        zfw::ByteReader sous = r.sousLecteur(2);
        CHECK(sous.lireU16() == 0x0102);
        CHECK_THROWS(sous.lireU8());   // le sous-lecteur ne voit pas la suite
        CHECK(r.lireU8() == 3);        // le lecteur principal a avancé de 2
        CHECK_THROWS(r.sousLecteur(10));
    }

    // Pointeur nul avec taille non nulle
    CHECK_THROWS(zfw::ByteReader(nullptr, 4));

    if (echecs == 0) {
        std::cout << "Tous les tests passent.\n";
        return 0;
    }
    std::cerr << echecs << " test(s) en échec.\n";
    return 1;
}