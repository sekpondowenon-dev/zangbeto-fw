#include "pare-feu/octets.hpp"
#include "pare-feu/erreurs.hpp"

namespace zfw {

ByteReader::ByteReader(const Octet* donnees, std::size_t taille)
    : donnees_(donnees), taille_(taille)
{
    if (donnees == nullptr && taille > 0) {
        throw ErreurAnalyse("tampon nul avec une taille non nulle");
    }
}

// On compare n à restant() et non pos_ + n à taille_ :
// l'addition pourrait déborder si n est énorme.
void ByteReader::exiger(std::size_t n) const
{
    if (n > restant()) {
        throw ErreurAnalyse("lecture hors limites : " + std::to_string(n) +
                            " octet(s) demandé(s), " +
                            std::to_string(restant()) + " restant(s)");
    }
}

Octet ByteReader::lireU8()
{
    exiger(1);
    return donnees_[pos_++];
}

std::uint16_t ByteReader::lireU16()
{
    exiger(2);
    const std::uint16_t v = static_cast<std::uint16_t>(
        (donnees_[pos_] << 8) | donnees_[pos_ + 1]);
    pos_ += 2;
    return v;
}

std::uint32_t ByteReader::lireU32()
{
    exiger(4);
    const std::uint32_t v =
        (static_cast<std::uint32_t>(donnees_[pos_]) << 24) |
        (static_cast<std::uint32_t>(donnees_[pos_ + 1]) << 16) |
        (static_cast<std::uint32_t>(donnees_[pos_ + 2]) << 8) |
        static_cast<std::uint32_t>(donnees_[pos_ + 3]);
    pos_ += 4;
    return v;
}

std::vector<Octet> ByteReader::lireOctets(std::size_t n)
{
    exiger(n);
    std::vector<Octet> sortie(donnees_ + pos_, donnees_ + pos_ + n);
    pos_ += n;
    return sortie;
}

void ByteReader::sauter(std::size_t n)
{
    exiger(n);
    pos_ += n;
}

ByteReader ByteReader::sousLecteur(std::size_t n)
{
    exiger(n);
    ByteReader sous(donnees_ + pos_, n);
    pos_ += n;
    return sous;
}

}  // namespace zfw