#pragma once
#include <cstdint>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

#include "pare-feu/octets.hpp"

namespace zfw {

constexpr std::uint32_t LIEN_ETHERNET = 1;

// Un paquet lu dans une capture
struct PaquetBrut {
    std::uint32_t secondes = 0;
    std::uint32_t fraction = 0;        // microsecondes ou nanosecondes
    std::uint32_t longueurReelle = 0;  // taille sur le fil
    std::vector<Octet> octets;         // octets effectivement capturés

    bool tronque() const { return octets.size() < longueurReelle; }
};

// Lecture séquentielle d'un fichier pcap classique
class LecteurPcap {
public:
    explicit LecteurPcap(const std::string& chemin);

    std::uint32_t typeLiaison() const { return liaison_; }
    bool nanoseconde() const { return nano_; }

    // Renvoie nullopt à la fin propre du fichier.
    // Lève ErreurPcap si le fichier est corrompu ou tronqué.
    std::optional<PaquetBrut> suivant();

private:
    std::uint16_t lire16(ByteReader& r) const;
    std::uint32_t lire32(ByteReader& r) const;

    std::ifstream fichier_;
    bool petitBoutiste_ = false;
    bool nano_ = false;
    std::uint32_t snaplen_ = 0;
    std::uint32_t liaison_ = 0;
};

// Écriture d'un fichier pcap (petit-boutiste, microsecondes, Ethernet)
class EcrivainPcap {
public:
    explicit EcrivainPcap(const std::string& chemin,
                          std::uint32_t snaplen = 65535);

    void ecrire(std::uint32_t secondes, std::uint32_t microsecondes,
                const std::vector<Octet>& trame);
    void fermer();

private:
    std::ofstream fichier_;
    std::uint32_t snaplen_;
};

}  // namespace zfw
