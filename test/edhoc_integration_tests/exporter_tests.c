#include <string.h>
#include <edhoc.h>
#include <zephyr/ztest.h>
#include <zephyr/debug/thread_analyzer.h>
#include "edhoc_test_vectors_exporter_v15.h"

void test_exporter(void)
{
	enum err err;

	uint8_t prk_exporter_buf[32];
	struct byte_array prk_exporter = { .ptr = prk_exporter_buf,
					   .len = sizeof(prk_exporter_buf) };

	uint8_t prk_out_new_buf[32];
	struct byte_array prk_out_new = { .ptr = prk_out_new_buf,
					  .len = sizeof(prk_out_new_buf) };

	uint8_t master_secret_buf[16];
	struct byte_array master_secret = { .ptr = master_secret_buf,
					    .len = sizeof(master_secret_buf) };

	uint8_t master_salt_buf[8];
	struct byte_array master_salt = { .ptr = master_salt_buf,
					  .len = sizeof(master_salt_buf) };

	struct byte_array prk_out = { .ptr = T1_PRK_OUT,
				      .len = sizeof(T1_PRK_OUT) };
	struct byte_array context = { .ptr = T1_KEY_UPDATE_CONTEXT,
				      .len = sizeof(T1_KEY_UPDATE_CONTEXT) };
	/***/
	/***/
	err = prk_out_update(SHA_256, &prk_out, &context, &prk_out_new);

	zassert_true(err == 0, "prk_out_update failed");
	zassert_mem_equal__(T1_PRK_OUT_NEW, prk_out_new.ptr, prk_out_new.len,
			    "wrong prk_out_new");
	/***/
	/***/
	err = prk_out2exporter(SHA_256, &prk_out, &prk_exporter);

	zassert_true(err == 0, "prk_out2exporter failed");
	zassert_mem_equal__(T1_PRK_EXPORTER, prk_exporter.ptr, prk_exporter.len,
			    "wrong prk_exporter");
	/***/
	/***/
	err = edhoc_exporter(SHA_256, OSCORE_MASTER_SECRET, &prk_exporter,
			     &master_secret);
	zassert_true(err == 0, "edhoc_exporter failed");
	zassert_mem_equal__(T1_OSCORE_MASTER_SECRET, master_secret.ptr,
			    master_secret.len, "wrong master_secret");
	/***/
	/***/
	err = edhoc_exporter(SHA_256, OSCORE_MASTER_SALT, &prk_exporter,
			     &master_salt);
	zassert_true(err == 0, "edhoc_exporter failed");
	zassert_mem_equal__(T1_OSCORE_MASTER_SALT, master_salt.ptr,
			    master_salt.len, "wrong master_salt");

#ifdef REPORT_STACK_USAGE
	thread_analyzer_print(0);
#endif
}

void t_exporter_context(void)
{
	uint8_t prk_buf[32] = { 0x07 };
	uint8_t context_buf[] = { 0x01, 0x02 };
	uint8_t out_1[16], out_2[16], out_3[16];
	struct byte_array prk = BYTE_ARRAY_INIT(prk_buf, sizeof(prk_buf));
	struct byte_array context = BYTE_ARRAY_INIT(context_buf,
						    sizeof(context_buf));
	struct byte_array out = BYTE_ARRAY_INIT(out_1, sizeof(out_1));

	/* with an empty context it is the OSCORE Master Secret */
	zassert_equal(edhoc_exporter(SHA_256, OSCORE_MASTER_SECRET, &prk, &out),
		      ok, "exporter");
	out = (struct byte_array)BYTE_ARRAY_INIT(out_2, sizeof(out_2));
	zassert_equal(edhoc_exporter_context(SHA_256, OSCORE_MASTER_SECRET,
					     &NULL_ARRAY, &prk, &out),
		      ok, "exporter with context");
	zassert_mem_equal__(out_1, out_2, sizeof(out_1), "different output");

	/* a NULL context is an empty context */
	memset(out_2, 0, sizeof(out_2));
	out = (struct byte_array)BYTE_ARRAY_INIT(out_2, sizeof(out_2));
	zassert_equal(edhoc_exporter_context(SHA_256, OSCORE_MASTER_SECRET, NULL,
					     &prk, &out),
		      ok, "exporter with a NULL context");
	zassert_mem_equal__(out_1, out_2, sizeof(out_1), "NULL context");

	/* the context and a label above 255 change the output */
	out = (struct byte_array)BYTE_ARRAY_INIT(out_2, sizeof(out_2));
	zassert_equal(edhoc_exporter_context(SHA_256, OSCORE_MASTER_SECRET,
					     &context, &prk, &out),
		      ok, "exporter with context");
	zassert_true(0 != memcmp(out_1, out_2, sizeof(out_1)),
		     "context ignored");

	out = (struct byte_array)BYTE_ARRAY_INIT(out_3, sizeof(out_3));
	zassert_equal(edhoc_exporter_context(SHA_256, 256 + OSCORE_MASTER_SECRET,
					     &NULL_ARRAY, &prk, &out),
		      ok, "large label");
	zassert_true(0 != memcmp(out_1, out_3, sizeof(out_1)),
		     "label truncated");

	/* the largest labels, with an output that needs a two-byte length */
	static const uint32_t labels[] = { 65000, 65536, UINT32_MAX };
	uint8_t long_out[300];

	for (uint32_t i = 0; i < ARRAY_SIZE(labels); i++) {
		out = (struct byte_array)BYTE_ARRAY_INIT(long_out,
							 sizeof(long_out));
		zassert_equal(edhoc_exporter_context(SHA_256, labels[i],
						     &NULL_ARRAY, &prk, &out),
			      ok, "label %u", labels[i]);
	}
}
