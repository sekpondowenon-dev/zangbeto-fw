#include "pare-feu/pcap.hpp"

#include <algorithm>
#include <limits>

#include "pare-feu/erreurs.hpp"

namespace zfw {

namespace {

constexpr std::size_t TAILLE_ENTETE_GLOBAL = 24;
constexpr std::size_t TAILLE_ENTETE_PAQUET = 16;
// Borne absolue : un paquet plus gros est considéré comme corrompu.
constexpr std::uint32_t TAILLE_MAX_PAQUET = 262144;

constexpr std::uint16_t inverser16(std::uint16_t v)
{
    return static_cast<std::uint16_t>((v << 8) | (v >> 8));
}

constexpr std::uint32_t inverser32(std::uint32_t v)
{
    return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) |
           ((v & 0x00FF0000u) >> 8) | ((v & 0xFF000000u) >> 24);
}

// Lit au plus n octets (moins si la fin du fichier arrive avant).
std::vector<Octet> lireJusqua(std::istream& f, std::size_t n)
{
    std::vector<Octet> v(n);
    if (n == 0) {
        return v;
    }
    f.read(reinterpret_cast<char*>(v.data()), static_cast<std::streamsize>(n));
    v.resize(static_cast<std::size_t>(f.gcount()));
    return v;
}

void ecrire16(std::ostream& f, std::uint16_t v)
{
    const char o[2] = {static_cast<char>(v & 0xFF),
                       static_cast<char>((v >> 8) & 0xFF)};
    f.write(o, 2);
}

void ecrire32(std::ostream& f, std::uint32_t v)
{
    const char o[4] = {static_cast<char>(v & 0xFF),
                       static_cast<char>((v >> 8) & 0xFF),
                       static_cast<char>((v >> 16) & 0xFF),
                       static_cast<char>((v >> 24) & 0xFF)};
    f.write(o, 4);
}

}  // namespace

// ---------------------------------------------------------------- Lecteur

std::uint16_t LecteurPcap::lire16(ByteReader& r) const
{
    const std::uint16_t v = r.lireU16();
    return petitBoutiste_ ? inverser16(v) : v;
}

std::uint32_t LecteurPcap::lire32(ByteReader& r) const
{
    const std::uint32_t v = r.lireU32();
    return petitBoutiste_ ? inverser32(v) : v;
}

LecteurPcap::LecteurPcap(const std::string& chemin)
    : fichier_(chemin, std::ios::binary)
{
    if (!fichier_) {
        throw ErreurFichier("impossible d'ouvrir le fichier : " + chemin);
    }

    const std::vector<Octet> entete = lireJusqua(fichier_, TAILLE_ENTETE_GLOBAL);
    if (entete.size() < TAILLE_ENTETE_GLOBAL) {
        throw ErreurPcap("en-tête global incomplet");
    }

    ByteReader r(entete);
    // Le magic est lu en ordre réseau : les 4 valeurs possibles
    // correspondent aux 4 variantes du format.
    switch (r.lireU32()) {
        case 0xA1B2C3D4u: petitBoutiste_ = false; nano_ = false; break;
        case 0xD4C3B2A1u: petitBoutiste_ = true;  nano_ = false; break;
        case 0xA1B23C4Du: petitBoutiste_ = false; nano_ = true;  break;
        case 0x4D3CB2A1u: petitBoutiste_ = true;  nano_ = true;  break;
        default: throw ErreurPcap("nombre magique inconnu");
    }

    const std::uint16_t majeure = lire16(r);
    r.sauter(2);  // version mineure
    r.sauter(8);  // fuseau horaire et précision (inutilisés)
    snaplen_ = lire32(r);
    liaison_ = lire32(r);

    if (majeure != 2) {
        throw ErreurPcap("version de pcap non prise en charge");
    }
    if (liaison_ != LIEN_ETHERNET) {
        throw ErreurPcap("type de liaison non pris en charge (Ethernet attendu)");
    }
    if (snaplen_ == 0 || snaplen_ > TAILLE_MAX_PAQUET) {
        snaplen_ = TAILLE_MAX_PAQUET;
    }
}

std::optional<PaquetBrut> LecteurPcap::suivant()
{
    const std::vector<Octet> entete = lireJusqua(fichier_, TAILLE_ENTETE_PAQUET);
    if (entete.empty()) {
        return std::nullopt;  // fin propre
    }
    if (entete.size() < TAILLE_ENTETE_PAQUET) {
        throw ErreurPcap("en-tête de paquet tronqué");
    }

    ByteReader r(entete);
    PaquetBrut p;
    p.secondes = lire32(r);
    p.fraction = lire32(r);
    const std::uint32_t capturee = lire32(r);
    p.longueurReelle = lire32(r);

    // On valide la longueur AVANT d'allouer quoi que ce soit.
    if (capturee > snaplen_) {
        throw ErreurPcap("longueur capturée supérieure au maximum autorisé");
    }
    if (capturee > p.longueurReelle) {
        throw ErreurPcap("longueur capturée supérieure à la longueur réelle");
    }

    p.octets = lireJusqua(fichier_, capturee);
    if (p.octets.size() < capturee) {
        throw ErreurPcap("paquet tronqué : fin de fichier prématurée");
    }
    return p;
}

// --------------------------------------------------------------- Écrivain

EcrivainPcap::EcrivainPcap(const std::string& chemin, std::uint32_t snaplen)
    : fichier_(chemin, std::ios::binary | std::ios::trunc), snaplen_(snaplen)
{
    if (!fichier_) {
        throw ErreurFichier("impossible de créer le fichier : " + chemin);
    }
    ecrire32(fichier_, 0xA1B2C3D4u);  // magic (écrit en petit-boutiste)
    ecrire16(fichier_, 2);            // version majeure
    ecrire16(fichier_, 4);            // version mineure
    ecrire32(fichier_, 0);            // fuseau horaire
    ecrire32(fichier_, 0);            // précision
    ecrire32(fichier_, snaplen_);
    ecrire32(fichier_, LIEN_ETHERNET);
    if (!fichier_) {
        throw ErreurFichier("échec d'écriture de l'en-tête : " + chemin);
    }
}

void EcrivainPcap::ecrire(std::uint32_t secondes, std::uint32_t microsecondes,
                          const std::vector<Octet>& trame)
{
    if (!fichier_.is_open()) {
        throw ErreurFichier("fichier pcap déjà fermé");
    }
    if (microsecondes >= 1000000u) {
        throw ErreurPcap("microsecondes hors plage");
    }
    if (static_cast<std::uint64_t>(trame.size()) >
        std::numeric_limits<std::uint32_t>::max()) {
        throw ErreurPcap("trame trop grande");
    }

    const std::size_t capturee = std::min<std::size_t>(trame.size(), snaplen_);
    ecrire32(fichier_, secondes);
    ecrire32(fichier_, microsecondes);
    ecrire32(fichier_, static_cast<std::uint32_t>(capturee));
    ecrire32(fichier_, static_cast<std::uint32_t>(trame.size()));
    if (capturee > 0) {
        fichier_.write(reinterpret_cast<const char*>(trame.data()),
                       static_cast<std::streamsize>(capturee));
    }
    if (!fichier_) {
        throw ErreurFichier("échec d'écriture d'un paquet");
    }
}

void EcrivainPcap::fermer()
{
    if (fichier_.is_open()) {
        fichier_.flush();
        const bool ok = static_cast<bool>(fichier_);
        fichier_.close();
        if (!ok) {
            throw ErreurFichier("échec lors de la fermeture du fichier");
        }
    }
}

}  // namespace zfw
