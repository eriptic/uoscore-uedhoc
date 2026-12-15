# SPDX-License-Identifier: Apache-2.0 OR MIT
#
# Included by the initiator_client and responder_server CMakeLists.txt after
# find_package(Zephyr). The credentials come from the test vectors in
# test_vectors/.

set(UOSCORE_UEDHOC_REPO_DIR ${CMAKE_CURRENT_LIST_DIR}/../../..)

target_sources(app PRIVATE ${UOSCORE_UEDHOC_REPO_DIR}/test_vectors/oscore_test_vectors.c)
target_include_directories(app PRIVATE
  ${CMAKE_CURRENT_LIST_DIR}
  ${UOSCORE_UEDHOC_REPO_DIR}/test_vectors
)
