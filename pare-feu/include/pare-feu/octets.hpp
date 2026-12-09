#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

namespace zfw {

using Octet = std::uint8_t;

// Lecteur d'octets en ordre réseau (big-endian).
// Ne possède PAS les données : le tampon doit rester valide
// pendant toute la vie du lecteur.
class ByteReader {
public:
    ByteReader(const Octet* donnees, std::size_t taille);
    explicit ByteReader(const std::vector<Octet>& tampon)
        : ByteReader(tampon.data(), tampon.size()) {}

    std::size_t position() const { return pos_; }
    std::size_t restant() const { return taille_ - pos_; }
    bool fini() const { return restant() == 0; }

    Octet lireU8();
    std::uint16_t lireU16();
    std::uint32_t lireU32();
    std::vector<Octet> lireOctets(std::size_t n);
    void sauter(std::size_t n);

    // Découpe les n prochains octets dans un nouveau lecteur
    // et avance le lecteur courant d'autant.
    ByteReader sousLecteur(std::size_t n);

private:
    void exiger(std::size_t n) const;

    const Octet* donnees_;
    std::size_t taille_;
    std::size_t pos_ = 0;
};

}  // namespace zfw