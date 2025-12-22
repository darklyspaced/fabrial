cmake_minimum_required(VERSION 4.2)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

project(fabrial)

add_executable(fabby utun.cpp ipv4.cpp)

add_custom_target(run
    COMMAND sudo $<TARGET_FILE:fabby>
    DEPENDS fabby
)
