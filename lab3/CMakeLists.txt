cmake_minimum_required(VERSION 3.20)
project(rsa_pki CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_compile_options(-Wall -Wextra -pedantic-errors)
add_compile_definitions(CPPHTTPLIB_OPENSSL_SUPPORT WITH_OPENSSL)

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(Boost REQUIRED CONFIG)
find_package(nlohmann_json REQUIRED)
find_package(GTest REQUIRED)

add_library(lab3_common STATIC rsa.cpp common.cpp sha256.cpp)

target_include_directories(lab3_common PUBLIC
${CMAKE_CURRENT_SOURCE_DIR}
${CMAKE_CURRENT_SOURCE_DIR}/../lab2
)

target_link_libraries(lab3_common PUBLIC
  OpenSSL::SSL
  OpenSSL::Crypto 
  Threads::Threads
  Boost::boost
  nlohmann_json::nlohmann_json
)

add_executable(keyserver keyserver.cpp)
target_link_libraries(keyserver PRIVATE lab3_common)

add_executable(client client.cpp)
target_link_libraries(client PRIVATE lab3_common)

add_executable(proxy proxy.cpp)
target_link_libraries(proxy PRIVATE lab3_common)

add_executable(lab3_test test.cpp)
target_link_libraries(lab3_test PRIVATE lab3_common GTest::gtest_main)

enable_testing()
include(GoogleTest)
gtest_discover_tests(lab3_test)
