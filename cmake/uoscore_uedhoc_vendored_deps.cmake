# SPDX-License-Identifier: Apache-2.0 OR MIT

# Build the third-party code in externals/ as CMake targets, for the Linux
# samples and a standalone development build.
#
# The uoscore-uedhoc library itself never compiles these sources. It only
# links the targets that the build environment provides (see
# UOSCORE_UEDHOC_DEPENDENCY_TARGETS in the top-level CMakeLists.txt). Real
# applications normally provide their own Mbed TLS and zcbor instead.
# The Zephyr module uses the compact25519 source list below; it takes Mbed TLS
# and zcbor from Zephyr's modules.
#
# Function:
#   uoscore_uedhoc_add_vendored_deps()
#     Creates the targets
#       MbedTLS::mbedcrypto, MbedTLS::mbedx509  (Mbed TLS's own CMake project)
#       zcbor, compact25519

include_guard(GLOBAL)

get_filename_component(UOSCORE_UEDHOC_EXTERNALS_DIR
  "${CMAKE_CURRENT_LIST_DIR}/../externals" ABSOLUTE)

# block() keeps the helper variable _ext local; PROPAGATE exports the lists.
block(PROPAGATE
    UOSCORE_UEDHOC_ZCBOR_SOURCES UOSCORE_UEDHOC_ZCBOR_INCLUDE_DIRS
    UOSCORE_UEDHOC_COMPACT25519_SOURCES UOSCORE_UEDHOC_COMPACT25519_INCLUDE_DIRS)
set(_ext "${UOSCORE_UEDHOC_EXTERNALS_DIR}")

set(UOSCORE_UEDHOC_ZCBOR_SOURCES
  ${_ext}/zcbor/src/zcbor_common.c
  ${_ext}/zcbor/src/zcbor_decode.c
  ${_ext}/zcbor/src/zcbor_encode.c
  ${_ext}/zcbor/src/zcbor_print.c
)
set(UOSCORE_UEDHOC_ZCBOR_INCLUDE_DIRS ${_ext}/zcbor/include)

set(UOSCORE_UEDHOC_COMPACT25519_SOURCES
  ${_ext}/compact25519/src/compact_ed25519.c
  ${_ext}/compact25519/src/compact_wipe.c
  ${_ext}/compact25519/src/compact_x25519.c
  ${_ext}/compact25519/src/c25519/c25519.c
  ${_ext}/compact25519/src/c25519/ed25519.c
  ${_ext}/compact25519/src/c25519/edsign.c
  ${_ext}/compact25519/src/c25519/f25519.c
  ${_ext}/compact25519/src/c25519/fprime.c
  ${_ext}/compact25519/src/c25519/sha512.c
)
set(UOSCORE_UEDHOC_COMPACT25519_INCLUDE_DIRS
  ${_ext}/compact25519/src
  ${_ext}/compact25519/src/c25519
)
endblock()

function(uoscore_uedhoc_add_vendored_deps)
  if(TARGET zcbor)
    return()
  endif()

  add_library(zcbor STATIC EXCLUDE_FROM_ALL ${UOSCORE_UEDHOC_ZCBOR_SOURCES})
  target_include_directories(zcbor SYSTEM PUBLIC ${UOSCORE_UEDHOC_ZCBOR_INCLUDE_DIRS})
  # The generated CBOR code in src/cbor requires canonical encoding.
  target_compile_definitions(zcbor PUBLIC ZCBOR_CANONICAL)

  add_library(compact25519 STATIC EXCLUDE_FROM_ALL
    ${UOSCORE_UEDHOC_COMPACT25519_SOURCES})
  target_include_directories(compact25519 SYSTEM PUBLIC
    ${UOSCORE_UEDHOC_COMPACT25519_INCLUDE_DIRS})

  if(NOT TARGET MbedTLS::mbedcrypto)
    set(ENABLE_PROGRAMS OFF CACHE BOOL "Build Mbed TLS programs")
    set(ENABLE_TESTING OFF CACHE BOOL "Build Mbed TLS tests")
    set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "Mbed TLS warnings as errors")
    # SYSTEM: consumers get the Mbed TLS headers as system includes, so
    # warnings in them do not fail builds with warnings as errors.
    add_subdirectory(${UOSCORE_UEDHOC_EXTERNALS_DIR}/mbedtls
      ${CMAKE_BINARY_DIR}/externals/mbedtls EXCLUDE_FROM_ALL SYSTEM)
  endif()
endfunction()
