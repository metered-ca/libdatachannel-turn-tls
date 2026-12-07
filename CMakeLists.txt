cmake_minimum_required(VERSION 3.16)
project(turn_native_cpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(BUILD_DEMO "Build the libdatachannel demo (needs libdatachannel built with USE_NICE=ON)" ON)
option(BUILD_TUNNEL_TESTS "Build the tunnel tests (need OpenSSL, POSIX only)" OFF)

if(MSVC)
	add_compile_definitions(_CRT_SECURE_NO_WARNINGS) # std::getenv in options.h
endif()

find_package(CURL REQUIRED)
find_package(Threads REQUIRED)

# The tunnel on its own: TurnTlsTunnel.h/.cpp + libcurl. Copy these two files
# into your project, or link this target.
add_library(turn_tls_tunnel STATIC TurnTlsTunnel.cpp TurnTlsTunnel.h)
target_include_directories(turn_tls_tunnel PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(turn_tls_tunnel PUBLIC CURL::libcurl Threads::Threads)
if(WIN32)
	target_link_libraries(turn_tls_tunnel PUBLIC ws2_32)
	target_compile_definitions(turn_tls_tunnel PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
endif()

# Connectivity check for the TLS path; needs no credential and no libdatachannel.
add_executable(turn-tls-probe turn_tls_probe.cpp options.h)
target_link_libraries(turn-tls-probe PRIVATE turn_tls_tunnel)

if(BUILD_DEMO)
	find_package(LibDataChannel REQUIRED)
	add_executable(turn-tls-demo main.cpp options.h)
	target_link_libraries(turn-tls-demo PRIVATE turn_tls_tunnel LibDataChannel::LibDataChannel)
endif()

if(BUILD_TUNNEL_TESTS)
	if(WIN32)
		message(FATAL_ERROR "The tunnel tests are POSIX only.")
	endif()
	enable_testing()
	find_package(OpenSSL REQUIRED)
	add_executable(tunnel-test tests/tunnel_test.cpp)
	target_link_libraries(tunnel-test PRIVATE turn_tls_tunnel OpenSSL::SSL OpenSSL::Crypto)
	add_test(NAME tunnel-test COMMAND tunnel-test)
	set_tests_properties(tunnel-test PROPERTIES TIMEOUT 120)
endif()
