cmake_minimum_required(VERSION 3.16)
project(ZangbetoFW VERSION 0.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(ZFW_SANITIZE "Activer AddressSanitizer" OFF)

# Options communes à toutes les cibles
add_library(zfw_options INTERFACE)
if(MSVC)
    target_compile_options(zfw_options INTERFACE /W4)
    if(ZFW_SANITIZE)
        target_compile_options(zfw_options INTERFACE /fsanitize=address)
    endif()
else()
    target_compile_options(zfw_options INTERFACE -Wall -Wextra)
    if(ZFW_SANITIZE)
        target_compile_options(zfw_options INTERFACE
            -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(zfw_options INTERFACE -fsanitize=address,undefined)
    endif()
endif()

enable_testing()
add_subdirectory(pare-feu)
add_subdirectory(zangbeto)
add_subdirectory(brouilleur)
add_subdirectory(tests)
