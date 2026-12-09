#include <cstdio>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <utility>
#include <vector>

#include "pare-feu/erreurs.hpp"
#include "pare-feu/pcap.hpp"

namespace {

using zfw::Octet;

int echecs = 0;

void verifier(bool condition, const char* description, int ligne)
{
    if (!condition) {
        std::cerr << "ECHEC (ligne " << ligne << ") : " << description << '\n';
        ++echecs;
    }
}

#define CHECK(cond) verifier((cond), #cond, __LINE__)
#define CHECK_THROWS(expr, Type)                                       \
    do {                                                               \
        bool leve = false;                                             \
        try { (void)(expr); }                                          \
        catch (const Type&) { leve = true; }                           \
        verifier(leve, #expr " devrait lever " #Type, __LINE__);       \
    } while (0)

std::vector<Octet> lireFichier(const std::string& chemin)
{
    std::ifstream f(chemin, std::ios::binary);
    const std::vector<char> c((std::istreambuf_iterator<char>(f)),
                              std::istreambuf_iterator<char>());
    return std::vector<Octet>(c.begin(), c.end());
}

void ecrireFichier(const std::string& chemin, const std::vector<Octet>& o)
{
    std::ofstream f(chemin, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(o.data()),
            static_cast<std::streamsize>(o.size()));
}

std::vector<zfw::PaquetBrut> lireTout(const std::string& chemin)
{
    zfw::LecteurPcap lecteur(chemin);
    std::vector<zfw::PaquetBrut> sortie;
    while (auto p = lecteur.suivant()) {
        sortie.push_back(std::move(*p));
    }
    return sortie;
}

void u32(std::vector<Octet>& v, std::uint32_t x)
{
    v.push_back(static_cast<Octet>(x >> 24));
    v.push_back(static_cast<Octet>(x >> 16));
    v.push_back(static_cast<Octet>(x >> 8));
    v.push_back(static_cast<Octet>(x));
}

// Fichier pcap gros-boutiste construit à la main, avec un seul paquet
std::vector<Octet> fichierBE(std::uint32_t snaplen, std::uint32_t capturee,
                             std::uint32_t reelle,
                             const std::vector<Octet>& donnees)
{
    std::vector<Octet> v = {0xA1, 0xB2, 0xC3, 0xD4, 0, 2, 0, 4};
    u32(v, 0);
    u32(v, 0);
    u32(v, snaplen);
    u32(v, 1);       // Ethernet
    u32(v, 1);       // secondes
    u32(v, 2);       // microsecondes
    u32(v, capturee);
    u32(v, reelle);
    v.insert(v.end(), donnees.begin(), donnees.end());
    return v;
}

}  // namespace

int main()
{
    std::vector<std::string> temporaires;
    auto tmp = [&](const std::string& nom) {
        temporaires.push_back(nom);
        return nom;
    };

    // Aller-retour écriture puis lecture
    {
        const std::string f = tmp("test_tmp_aller_retour.pcap");
        const std::vector<Octet> t1 = {1, 2, 3, 4, 5};
        const std::vector<Octet> t2 = {0xAA};
        const std::vector<Octet> t3(60, 0x5A);
        {
            zfw::EcrivainPcap e(f);
            e.ecrire(10, 500, t1);
            e.ecrire(11, 0, t2);
            e.ecrire(12, 999999, t3);
            e.fermer();
        }
        zfw::LecteurPcap l(f);
        CHECK(l.typeLiaison() == zfw::LIEN_ETHERNET);
        CHECK(!l.nanoseconde());

        const auto lus = lireTout(f);
        CHECK(lus.size() == 3);
        if (lus.size() == 3) {
            CHECK(lus[0].octets == t1);
            CHECK(lus[0].secondes == 10);
            CHECK(lus[0].fraction == 500);
            CHECK(!lus[0].tronque());
            CHECK(lus[1].octets == t2);
            CHECK(lus[2].octets == t3);
            CHECK(lus[2].fraction == 999999);
        }
    }

    // Paquet plus grand que snaplen : tronqué à l'écriture
    {
        const std::string f = tmp("test_tmp_snaplen.pcap");
        {
            zfw::EcrivainPcap e(f, 4);
            e.ecrire(1, 0, std::vector<Octet>(10, 7));
            e.fermer();
        }
        const auto lus = lireTout(f);
        CHECK(lus.size() == 1);
        if (lus.size() == 1) {
            CHECK(lus[0].octets.size() == 4);
            CHECK(lus[0].longueurReelle == 10);
            CHECK(lus[0].tronque());
        }
    }

    // Fichier inexistant
    CHECK_THROWS(zfw::LecteurPcap("fichier_qui_nexiste_pas.pcap"),
                 zfw::ErreurFichier);

    // Fichiers corrompus : en-tête global
    {
        const std::string f = tmp("test_tmp_corrompu.pcap");
        ecrireFichier(f, std::vector<Octet>());            // fichier vide
        CHECK_THROWS(zfw::LecteurPcap(f), zfw::ErreurPcap);
        ecrireFichier(f, std::vector<Octet>(10, 1));       // en-tête incomplet
        CHECK_THROWS(zfw::LecteurPcap(f), zfw::ErreurPcap);
        ecrireFichier(f, std::vector<Octet>(24, 0));       // magic inconnu
        CHECK_THROWS(zfw::LecteurPcap(f), zfw::ErreurPcap);
    }

    // Fichier tronqué au milieu d'un paquet ou d'un en-tête de paquet
    {
        const std::string f = tmp("test_tmp_tronque.pcap");
        {
            zfw::EcrivainPcap e(f);
            e.ecrire(1, 0, std::vector<Octet>(20, 9));
            e.fermer();
        }
        std::vector<Octet> octets = lireFichier(f);
        std::vector<Octet> coupe = octets;
        coupe.resize(coupe.size() - 3);                    // données coupées
        ecrireFichier(f, coupe);
        CHECK_THROWS(lireTout(f), zfw::ErreurPcap);

        octets.resize(24 + 5);                             // en-tête coupé
        ecrireFichier(f, octets);
        CHECK_THROWS(lireTout(f), zfw::ErreurPcap);
    }

    // Fichier gros-boutiste construit à la main
    {
        const std::string f = tmp("test_tmp_be.pcap");
        ecrireFichier(f, fichierBE(65535, 3, 3, {0xAA, 0xBB, 0xCC}));
        const auto lus = lireTout(f);
        CHECK(lus.size() == 1);
        if (lus.size() == 1) {
            CHECK(lus[0].secondes == 1);
            CHECK(lus[0].fraction == 2);
            CHECK((lus[0].octets == std::vector<Octet>{0xAA, 0xBB, 0xCC}));
        }
    }

    // Longueurs incohérentes : rejet sans allocation ni lecture hors limites
    {
        const std::string f = tmp("test_tmp_longueurs.pcap");
        ecrireFichier(f, fichierBE(4, 8, 8, std::vector<Octet>(8, 1)));
        CHECK_THROWS(lireTout(f), zfw::ErreurPcap);        // capturée > snaplen

        ecrireFichier(f, fichierBE(65535, 5, 3, std::vector<Octet>(5, 1)));
        CHECK_THROWS(lireTout(f), zfw::ErreurPcap);        // capturée > réelle

        ecrireFichier(f, fichierBE(65535, 0xFFFFFFFFu, 0xFFFFFFFFu,
                                   std::vector<Octet>()));
        CHECK_THROWS(lireTout(f), zfw::ErreurPcap);        // longueur géante
    }

    for (const auto& nom : temporaires) {
        std::remove(nom.c_str());
    }

    if (echecs == 0) {
        std::cout << "Tous les tests pcap passent.\n";
        return 0;
    }
    std::cerr << echecs << " test(s) en échec.\n";
    return 1;
}
