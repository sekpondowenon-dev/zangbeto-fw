#pragma once
#include <stdexcept>
#include <string>

namespace zfw {

// Racine de toutes les erreurs du projet
class ErreurZangbeto : public std::runtime_error {
public:
    explicit ErreurZangbeto(const std::string& message)
        : std::runtime_error(message) {}
};

// Paquet ou fichier mal formé (tronqué, longueur incohérente...)
class ErreurAnalyse : public ErreurZangbeto {
public:
    explicit ErreurAnalyse(const std::string& message)
        : ErreurZangbeto(message) {}
};

// Fichier de capture corrompu ou non pris en charge
class ErreurPcap : public ErreurAnalyse {
public:
    explicit ErreurPcap(const std::string& message)
        : ErreurAnalyse(message) {}
};

// Impossible d'ouvrir, lire ou écrire un fichier
class ErreurFichier : public ErreurZangbeto {
public:
    explicit ErreurFichier(const std::string& message)
        : ErreurZangbeto(message) {}
};

}  // namespace zfw
