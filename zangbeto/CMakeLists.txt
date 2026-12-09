find_package(Qt6 REQUIRED COMPONENTS Widgets Network Sql)
set(CMAKE_AUTOMOC ON)

add_executable(zangbeto main.cpp)
target_link_libraries(zangbeto PRIVATE
    Qt6::Widgets Qt6::Network Qt6::Sql pare-feu zfw_options)