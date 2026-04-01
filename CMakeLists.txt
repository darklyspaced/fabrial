cmake_minimum_required(VERSION 4.2)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_CXX_STANDARD 20)

project(fabrial)

find_package(Boost REQUIRED)
add_executable(fabby utun.cpp ipv4.cpp tcp.cpp parsing.cpp)
target_link_libraries(fabby Boost::headers)

add_custom_target(run
    COMMAND sudo $<TARGET_FILE:fabby>
    DEPENDS fabby
)
