#include <iostream>
#include "pare-feu/version.hpp"

int main()
{
    std::cout << "Brouilleur v" << zfw::version() << '\n';
    return 0;
}