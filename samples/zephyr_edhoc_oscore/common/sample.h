/* SPDX-License-Identifier: Apache-2.0 OR MIT */

/*
 * Shared by the Zephyr EDHOC + OSCORE initiator (client) and responder
 * (server). The values match the Linux samples in samples/linux_edhoc_oscore,
 * so a Zephyr app can also talk to a Linux app.
 */

#ifndef SAMPLE_H
#define SAMPLE_H

#include <zephyr/kernel.h>

#include "edhoc.h"
#include "oscore.h"
#include "edhoc_test_vectors_p256_v16.h"

/* CoAP default port, also used by the Linux samples */
#define SAMPLE_PORT 5683

/* Content-Format application/edhoc+cbor-seq (RFC 9528) */
#define SAMPLE_CONTENT_FORMAT_EDHOC 64

/* Large enough for EDHOC messages with X.509 certificates */
#define SAMPLE_BUF_LEN 1024

/* Test vector 1 of edhoc_test_vectors_p256_v16.h provides the credentials */
#define SAMPLE_TV (&test_vectors[0])

/* A struct byte_array from a test vector field and its _len field */
#define TV_BA(field)                                                           \
	{                                                                      \
		.len = SAMPLE_TV->field##_len,                                 \
		.ptr = (uint8_t *)SAMPLE_TV->field                             \
	}

/* T1__ID_CONTEXT: ID Context of the OSCORE context, as in the Linux samples */
#include "oscore_test_vectors.h"

#ifdef CONFIG_ARCH_POSIX
#include <posix_board_if.h>
/* On native_sim, end the process so that scripts see the result */
#define SAMPLE_EXIT(code) posix_exit(code)
#else
#define SAMPLE_EXIT(code) k_sleep(K_FOREVER)
#endif

#endif /* SAMPLE_H */
