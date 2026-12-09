add_library(pare-feu STATIC src/version.cpp src/octets.cpp)
target_include_directories(pare-feu PUBLIC include)
target_link_libraries(pare-feu PRIVATE zfw_options)
