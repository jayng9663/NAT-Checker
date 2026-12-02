cmake_minimum_required(VERSION 3.16)

project(nat_check
	VERSION 1.1.0
	DESCRIPTION "RFC-compliant NAT type detection for Linux"
	LANGUAGES CXX)

# --- Options ---------------------------------------------------------------
option(NATCHECK_STATIC "Link the binary statically (portable releases)" OFF)

# Version string baked into the binary. The release workflow passes the tag,
# e.g. -DNATCHECK_VERSION=1.2.3. Otherwise it comes from `git describe` at
# configure time (e.g. 1.1.0-3-gabc1234), falling back to PROJECT_VERSION when
# the source is not a git checkout.
if(NOT NATCHECK_VERSION)
	set(NATCHECK_VERSION "${PROJECT_VERSION}")
	find_package(Git QUIET)
	if(GIT_FOUND AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/.git")
		execute_process(
			COMMAND "${GIT_EXECUTABLE}" describe --tags --dirty --always
			WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
			OUTPUT_VARIABLE _natcheck_git_desc
			OUTPUT_STRIP_TRAILING_WHITESPACE
			RESULT_VARIABLE _natcheck_git_rc
			ERROR_QUIET)
		if(_natcheck_git_rc EQUAL 0 AND _natcheck_git_desc)
			string(REGEX REPLACE "^v" "" NATCHECK_VERSION "${_natcheck_git_desc}")
		endif()
	endif()
endif()
message(STATUS "nat_check version: ${NATCHECK_VERSION}")

# --- Targets ---------------------------------------------------------------
# Everything except main.cpp lives in a static library so the unit tests can
# link the same code the binary uses.
find_package(Threads REQUIRED) # parallel DNS lookups

add_library(natcheck_core STATIC
	src/address.cpp
	src/crc32.cpp
	src/group.cpp
	src/group_proto.cpp
	src/group_room.cpp
	src/json.cpp
	src/line_editor.cpp
	src/nat_detector.cpp
	src/output.cpp
	src/peer.cpp
	src/peer_proto.cpp
	src/serve.cpp
	src/stun.cpp
	src/stun_client.cpp
	src/term.cpp
	src/udp_socket.cpp)
target_include_directories(natcheck_core PUBLIC src)
target_compile_features(natcheck_core PUBLIC cxx_std_17)
target_compile_definitions(natcheck_core PUBLIC
	NATCHECK_VERSION="${NATCHECK_VERSION}")
target_compile_options(natcheck_core PUBLIC -Wall -Wextra)
target_link_libraries(natcheck_core PUBLIC Threads::Threads)

add_executable(nat_check src/main.cpp)
target_link_libraries(nat_check PRIVATE natcheck_core)

if(NATCHECK_STATIC)
	# Fully static binary so releases run on any Linux distro regardless of
	# its glibc/libstdc++ version. Build it against musl (see README): a static
	# glibc binary still loads the host's NSS plugins for DNS and can crash.
	target_link_options(nat_check PRIVATE -static -static-libgcc -static-libstdc++)
	include(CheckCXXSourceCompiles)
	check_cxx_source_compiles("#include <features.h>
		#ifndef __GLIBC__
		#error not glibc
		#endif
		int main() { return 0; }" NATCHECK_IS_GLIBC)
	if(NATCHECK_IS_GLIBC)
		message(WARNING "NATCHECK_STATIC with glibc: DNS lookups in a static glibc "
			"binary load the host's NSS modules and may crash. Build static "
			"releases with musl (e.g. in Alpine) as the release workflow does.")
	endif()
endif()

# --- Tests -----------------------------------------------------------------
# Offline unit tests (no network): `ctest --test-dir build`.
option(NATCHECK_BUILD_TESTS "Build the unit tests" ON)
if(NATCHECK_BUILD_TESTS)
	enable_testing()
	add_executable(nat_check_tests
		tests/test_main.cpp
		tests/test_address.cpp
		tests/test_crc32.cpp
		tests/test_group.cpp
		tests/test_json.cpp
		tests/test_line_editor.cpp
		tests/test_peer.cpp
		tests/test_stun.cpp
		tests/test_term.cpp)
	target_link_libraries(nat_check_tests PRIVATE natcheck_core)
	add_test(NAME unit COMMAND nat_check_tests)
endif()

# --- Install ---------------------------------------------------------------
include(GNUInstallDirs)
install(TARGETS nat_check RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
