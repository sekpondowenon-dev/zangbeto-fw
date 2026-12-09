add_executable(test_octets test_octets.cpp)
target_link_libraries(test_octets PRIVATE pare-feu zfw_options)
add_test(NAME octets COMMAND test_octets)
