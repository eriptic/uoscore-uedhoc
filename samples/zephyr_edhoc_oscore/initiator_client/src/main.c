/* SPDX-License-Identifier: Apache-2.0 OR MIT */

/*
 * EDHOC initiator and OSCORE client.
 *
 * 1. Runs EDHOC with the responder; the messages are CoAP POST requests to
 *    /.well-known/edhoc.
 * 2. Derives the OSCORE master secret and salt from the EDHOC result.
 * 3. Sends an OSCORE-protected GET /tv1. The server answers the first
 *    request with 4.01 and an Echo option (RFC 9175); the client sends the
 *    request again with that Echo value and gets the protected response.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/net/coap.h>
#include <zephyr/net/socket.h>

#include "sample.h"

#define MAX_OSCORE_REQUESTS 3

static uint8_t buf[SAMPLE_BUF_LEN];

static int connect_to_server(void)
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons(SAMPLE_PORT),
	};
	int sock;

	if (zsock_inet_pton(AF_INET, CONFIG_SAMPLE_SERVER_ADDR,
			    &addr.sin_addr) != 1) {
		printk("invalid server address %s\n", CONFIG_SAMPLE_SERVER_ADDR);
		return -1;
	}
	sock = zsock_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (sock < 0) {
		printk("socket() failed: %d\n", errno);
		return -1;
	}
	if (zsock_connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		printk("connect() failed: %d\n", errno);
		zsock_close(sock);
		return -1;
	}
	return sock;
}

/* EDHOC transport: send an EDHOC message in a CoAP POST request */
static enum err tx(void *sock, struct byte_array *data)
{
	static const char *const path[] = { ".well-known", "edhoc" };
	struct coap_packet req;
	int r;

	r = coap_packet_init(&req, buf, sizeof(buf), COAP_VERSION_1,
			     COAP_TYPE_CON, COAP_TOKEN_MAX_LEN,
			     coap_next_token(), COAP_METHOD_POST,
			     coap_next_id());
	for (size_t i = 0; r == 0 && i < ARRAY_SIZE(path); i++) {
		r = coap_packet_append_option(&req, COAP_OPTION_URI_PATH,
					      path[i], strlen(path[i]));
	}
	if (r == 0) {
		r = coap_append_option_int(&req, COAP_OPTION_CONTENT_FORMAT,
					   SAMPLE_CONTENT_FORMAT_EDHOC);
	}
	if (r == 0) {
		r = coap_packet_append_payload_marker(&req);
	}
	if (r == 0) {
		r = coap_packet_append_payload(&req, data->ptr, data->len);
	}
	if (r != 0 || zsock_send(*(int *)sock, req.data, req.offset, 0) < 0) {
		return unexpected_result_from_ext_lib;
	}
	return ok;
}

/* EDHOC transport: receive an EDHOC message from a CoAP response */
static enum err rx(void *sock, struct byte_array *data)
{
	struct coap_packet resp;
	const uint8_t *payload;
	uint16_t payload_len;
	ssize_t n;

	n = zsock_recv(*(int *)sock, buf, sizeof(buf), 0);
	if (n < 0 || coap_packet_parse(&resp, buf, n, NULL, 0) != 0) {
		return unexpected_result_from_ext_lib;
	}
	payload = coap_packet_get_payload(&resp, &payload_len);
	if (payload == NULL || payload_len > data->len) {
		return buffer_to_small;
	}
	memcpy(data->ptr, payload, payload_len);
	data->len = payload_len;
	return ok;
}

static enum err run_edhoc(int sock, struct byte_array *prk_out)
{
	struct edhoc_initiator_context c_i = {
		.c_i = TV_BA(c_i),
		.method = (enum method_type)*SAMPLE_TV->method,
		.suites_i = TV_BA(SUITES_I),
		.ead_1 = TV_BA(ead_1),
		.ead_3 = TV_BA(ead_3),
		.id_cred_i = TV_BA(id_cred_i),
		.cred_i = TV_BA(cred_i),
		.g_x = TV_BA(g_x_raw),
		.x = TV_BA(x_raw),
		.g_i = TV_BA(g_i_raw),
		.i = TV_BA(i_raw),
		.sk_i = TV_BA(sk_i_raw),
		.pk_i = TV_BA(pk_i_raw),
		.sock = &sock,
	};
	struct other_party_cred cred_r = {
		.id_cred = TV_BA(id_cred_r),
		.cred = TV_BA(cred_r),
		.pk = TV_BA(pk_r_raw),
		.g = TV_BA(g_r_raw),
		.ca = TV_BA(ca_r),
		.ca_pk = TV_BA(ca_r_pk),
	};
	struct cred_array cred_r_array = { .len = 1, .ptr = &cred_r };
	BYTE_ARRAY_NEW(err_msg, 0, 0);

	/*
	 * The test vector provides fixed ephemeral keys, so that the result
	 * can be compared with the test vector. A real application generates
	 * fresh keys with ephemeral_dh_key_gen() for every run.
	 */
	return edhoc_initiator_run(&c_i, &cred_r_array, &err_msg, prk_out, tx,
				   rx, NULL);
}

static enum err init_oscore(struct byte_array *prk_out, struct context *c)
{
	BYTE_ARRAY_NEW(prk_exporter, 32, 32);
	BYTE_ARRAY_NEW(master_secret, 16, 16);
	BYTE_ARRAY_NEW(master_salt, 8, 8);
	enum err r;

	r = prk_out2exporter(SHA_256, prk_out, &prk_exporter);
	if (r == ok) {
		r = edhoc_exporter(SHA_256, OSCORE_MASTER_SECRET, &prk_exporter,
				   &master_secret);
	}
	if (r == ok) {
		r = edhoc_exporter(SHA_256, OSCORE_MASTER_SALT, &prk_exporter,
				   &master_salt);
	}
	if (r != ok) {
		return r;
	}

	/* The EDHOC connection identifiers are the OSCORE sender and
	 * recipient IDs, as in the Linux samples. */
	struct oscore_init_params params = {
		.master_secret = master_secret,
		.sender_id = TV_BA(c_r),
		.recipient_id = TV_BA(c_i),
		.id_context = { .len = T1__ID_CONTEXT_LEN,
				.ptr = (uint8_t *)T1__ID_CONTEXT },
		.master_salt = master_salt,
		.aead_alg = OSCORE_AES_CCM_16_64_128,
		.hkdf = OSCORE_SHA_256,
		.fresh_master_secret_salt = true,
	};
	return oscore_context_init(&params, c);
}

/*
 * Sends GET /tv1 protected with OSCORE and receives the response.
 * Returns the CoAP response code, or -1 on error.
 */
static int oscore_get(int sock, struct context *c, uint8_t *echo,
		      uint8_t *echo_len)
{
	static const char path[] = "tv1";
	uint8_t coap[256], oscore[256];
	uint32_t oscore_len = sizeof(oscore), coap_len = sizeof(coap);
	struct coap_packet pkt;
	struct coap_option opt;
	const uint8_t *payload;
	uint16_t payload_len;
	ssize_t n;
	int r;

	r = coap_packet_init(&pkt, coap, sizeof(coap), COAP_VERSION_1,
			     COAP_TYPE_CON, COAP_TOKEN_MAX_LEN,
			     coap_next_token(), COAP_METHOD_GET,
			     coap_next_id());
	if (r == 0) {
		r = coap_packet_append_option(&pkt, COAP_OPTION_URI_PATH, path,
					      strlen(path));
	}
	if (r == 0 && *echo_len > 0) {
		r = coap_packet_append_option(&pkt, COAP_OPTION_ECHO, echo,
					      *echo_len);
	}
	if (r != 0 || coap2oscore(pkt.data, pkt.offset, oscore, &oscore_len,
				  c) != ok) {
		return -1;
	}
	if (zsock_send(sock, oscore, oscore_len, 0) < 0) {
		return -1;
	}

	n = zsock_recv(sock, buf, sizeof(buf), 0);
	if (n < 0 || oscore2coap(buf, n, coap, &coap_len, c) != ok ||
	    coap_packet_parse(&pkt, coap, coap_len, NULL, 0) != 0) {
		return -1;
	}

	*echo_len = 0;
	if (coap_find_options(&pkt, COAP_OPTION_ECHO, &opt, 1) == 1) {
		memcpy(echo, opt.value, opt.len);
		*echo_len = opt.len;
	}
	payload = coap_packet_get_payload(&pkt, &payload_len);
	if (payload != NULL) {
		char text[64] = { 0 };

		memcpy(text, payload, MIN(payload_len, sizeof(text) - 1));
		printk("response payload: %s\n", text);
	}
	return coap_header_get_code(&pkt);
}

int main(void)
{
	BYTE_ARRAY_NEW(prk_out, 32, 32);
	struct context c;
	uint8_t echo[12];
	uint8_t echo_len = 0;
	int sock, code;

	printk("EDHOC initiator / OSCORE client, server %s:%d\n",
	       CONFIG_SAMPLE_SERVER_ADDR, SAMPLE_PORT);

	sock = connect_to_server();
	if (sock < 0) {
		SAMPLE_EXIT(1);
	}

	if (run_edhoc(sock, &prk_out) != ok) {
		printk("EDHOC failed\n");
		SAMPLE_EXIT(1);
	}
	printk("EDHOC completed\n");

	if (init_oscore(&prk_out, &c) != ok) {
		printk("OSCORE context initialization failed\n");
		SAMPLE_EXIT(1);
	}

	for (int i = 0; i < MAX_OSCORE_REQUESTS; i++) {
		code = oscore_get(sock, &c, echo, &echo_len);
		if (code == COAP_RESPONSE_CODE_CONTENT) {
			printk("OSCORE request and response succeeded\n");
			zsock_close(sock);
			SAMPLE_EXIT(0);
		}
		if (code == COAP_RESPONSE_CODE_UNAUTHORIZED && echo_len > 0) {
			printk("server asked for Echo, sending the request again\n");
			continue;
		}
		printk("OSCORE request failed (%d)\n", code);
		break;
	}

	zsock_close(sock);
	SAMPLE_EXIT(1);
	return 0;
}
