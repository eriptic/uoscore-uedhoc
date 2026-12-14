/*
 * Copyright (c) 2026 Last Lock.
 *
 * SPDX-License-Identifier: Apache-2.0 or MIT
 */

#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include "common/memcpy_s.h"

void t_secure_zero(void)
{
	uint8_t buf[16];

	memset(buf, 0xaa, sizeof(buf));
	secure_zero(buf, sizeof(buf) - 1);
	for (uint32_t i = 0; i < sizeof(buf) - 1; i++) {
		zassert_equal(buf[i], 0, "byte %u not cleared", i);
	}
	zassert_equal(buf[sizeof(buf) - 1], 0xaa, "wrote past the end");
}
