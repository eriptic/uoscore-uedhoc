/* SPDX-License-Identifier: Apache-2.0 OR MIT */

/*
 * EDHOC responder and OSCORE server.
 *
 * 1. Runs EDHOC with the initiator; the messages arrive in CoAP POST
 *    requests, and the responses carry the responder's messages.
 * 2. Derives the OSCORE master secret and salt from the EDHOC result.
 * 3. Answers OSCORE-protected requests. The first request after the context
 *    is created gets 4.01 with an Echo option (RFC 9175), every later one
 *    2.05 with a short text.
 */

#include <errno.h>
#include <string.h>

#include <zephyr/net/coap.h>
#include <zephyr/net/socket.h>

#include "sample.h"

static uint8_t buf[SAMPLE_BUF_LEN];

/* The request that the next EDHOC response answers */
static struct {
	struct sockaddr_in addr;
	socklen_t addr_len;
	uint8_t token[COAP_TOKEN_MAX_LEN];
	uint8_t token_len;
	uint16_t id;
} peer;

static int start_server(void)
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons(SAMPLE_PORT),
		.sin_addr.s_addr = htonl(INADDR_ANY),
	};
	int sock;

	sock = zsock_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	if (sock < 0) {
		printk("socket() failed: %d\n", errno);
		return -1;
	}
	if (zsock_bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		printk("bind() failed: %d\n", errno);
		zsock_close(sock);
		return -1;
	}
	return sock;
}

/* Receives a datagram and remembers its sender. */
static ssize_t receive(int sock, uint8_t *data, size_t len)
{
	peer.addr_len = sizeof(peer.addr);
	return zsock_recvfrom(sock, data, len, 0, (struct sockaddr *)&peer.addr,
			      &peer.addr_len);
}

static int reply(int sock, const uint8_t *data, size_t len)
{
	return zsock_sendto(sock, data, len, 0, (struct sockaddr *)&peer.addr,
			    peer.addr_len);
}

/* EDHOC transport: receive an EDHOC message from a CoAP POST request */
static enum err rx(void *sock, struct byte_array *data)
{
	struct coap_packet req;
	const uint8_t *payload;
	uint16_t payload_len;
	ssize_t n;

	n = receive(*(int *)sock, buf, sizeof(buf));
	if (n < 0 || coap_packet_parse(&req, buf, n, NULL, 0) != 0) {
		return unexpected_result_from_ext_lib;
	}
	peer.token_len = coap_header_get_token(&req, peer.token);
	peer.id = coap_header_get_id(&req);

	payload = coap_packet_get_payload(&req, &payload_len);
	if (payload == NULL || payload_len > data->len) {
		return buffer_to_small;
	}
	memcpy(data->ptr, payload, payload_len);
	data->len = payload_len;
	return ok;
}

/* EDHOC transport: send an EDHOC message in the response to the request */
static enum err tx(void *sock, struct byte_array *data)
{
	struct coap_packet resp;
	int r;

	r = coap_packet_init(&resp, buf, sizeof(buf), COAP_VERSION_1,
			     COAP_TYPE_ACK, peer.token_len, peer.token,
			     COAP_RESPONSE_CODE_CHANGED, peer.id);
	if (r == 0) {
		r = coap_append_option_int(&resp, COAP_OPTION_CONTENT_FORMAT,
					   SAMPLE_CONTENT_FORMAT_EDHOC);
	}
	if (r == 0) {
		r = coap_packet_append_payload_marker(&resp);
	}
	if (r == 0) {
		r = coap_packet_append_payload(&resp, data->ptr, data->len);
	}
	if (r != 0 || reply(*(int *)sock, resp.data, resp.offset) < 0) {
		return unexpected_result_from_ext_lib;
	}
	return ok;
}

static enum err run_edhoc(int sock, struct byte_array *prk_out)
{
	struct edhoc_responder_context c_r = {
		.c_r = TV_BA(c_r),
		.suites_r = TV_BA(SUITES_R),
		.g_y = TV_BA(g_y_raw),
		.y = TV_BA(y_raw),
		.g_r = TV_BA(g_r_raw),
		.r = TV_BA(r_raw),
		.ead_2 = TV_BA(ead_2),
		.ead_4 = TV_BA(ead_4),
		.id_cred_r = TV_BA(id_cred_r),
		.cred_r = TV_BA(cred_r),
		.sk_r = TV_BA(sk_r_raw),
		.pk_r = TV_BA(pk_r_raw),
		.sock = &sock,
	};
	struct other_party_cred cred_i = {
		.id_cred = TV_BA(id_cred_i),
		.cred = TV_BA(cred_i),
		.pk = TV_BA(pk_i_raw),
		.g = TV_BA(g_i_raw),
		.ca = TV_BA(ca_i),
		.ca_pk = TV_BA(ca_i_pk),
	};
	struct cred_array cred_i_array = { .len = 1, .ptr = &cred_i };
	BYTE_ARRAY_NEW(err_msg, 0, 0);

	/*
	 * The test vector provides fixed ephemeral keys, so that the result
	 * can be compared with the test vector. A real application generates
	 * fresh keys with ephemeral_dh_key_gen() for every run.
	 */
	return edhoc_responder_run(&c_r, &cred_i_array, &err_msg, prk_out, tx,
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

	/* The client's IDs, swapped */
	struct oscore_init_params params = {
		.master_secret = master_secret,
		.sender_id = TV_BA(c_i),
		.recipient_id = TV_BA(c_r),
		.id_context = { .len = T1__ID_CONTEXT_LEN,
				.ptr = (uint8_t *)T1__ID_CONTEXT },
		.master_salt = master_salt,
		.aead_alg = OSCORE_AES_CCM_16_64_128,
		.hkdf = OSCORE_SHA_256,
		.fresh_master_secret_salt = true,
	};
	return oscore_context_init(&params, c);
}

/* Builds the CoAP response to the request in req. */
static int build_response(struct coap_packet *req, bool ask_for_echo,
			  uint8_t *data, size_t len, struct coap_packet *resp)
{
	/*
	 * An example Echo value. A real server computes it as described in
	 * RFC 9175 Appendix A.2 or A.3.
	 */
	static const uint8_t echo[] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
					0x06, 0x07, 0x08, 0x09, 0x10, 0x11 };
	static const char text[] = "This is a response!";
	uint8_t token[COAP_TOKEN_MAX_LEN];
	uint8_t token_len = coap_header_get_token(req, token);
	int r;

	r = coap_packet_init(resp, data, len, COAP_VERSION_1, COAP_TYPE_ACK,
			     token_len, token,
			     ask_for_echo ? COAP_RESPONSE_CODE_UNAUTHORIZED :
					    COAP_RESPONSE_CODE_CONTENT,
			     coap_header_get_id(req));
	if (r != 0) {
		return r;
	}
	if (ask_for_echo) {
		return coap_packet_append_option(resp, COAP_OPTION_ECHO, echo,
						 sizeof(echo));
	}
	r = coap_packet_append_payload_marker(resp);
	if (r == 0) {
		r = coap_packet_append_payload(resp, text, strlen(text));
	}
	return r;
}

static void serve_oscore(int sock, struct context *c)
{
	uint8_t coap[256], resp_buf[256], oscore[256];
	struct coap_packet req, resp;

	while (true) {
		uint32_t coap_len = sizeof(coap), oscore_len = sizeof(oscore);
		ssize_t n = receive(sock, buf, sizeof(buf));
		enum err r;
		bool ask_for_echo;

		if (n < 0) {
			printk("recvfrom() failed: %d\n", errno);
			return;
		}

		r = oscore2coap(buf, n, coap, &coap_len, c);
		if (r == first_request_after_reboot) {
			/* The request itself can't be used yet; answer it
			 * based on its header, which is not encrypted. */
			ask_for_echo = true;
			r = coap_packet_parse(&req, buf, n, NULL, 0) == 0 ?
				    ok :
				    cbor_decoding_error;
		} else {
			ask_for_echo = false;
			if (r == ok &&
			    coap_packet_parse(&req, coap, coap_len, NULL, 0)) {
				r = cbor_decoding_error;
			}
		}
		if (r != ok) {
			printk("dropped a message that is not a valid OSCORE request (%d)\n",
			       r);
			continue;
		}

		if (build_response(&req, ask_for_echo, resp_buf,
				   sizeof(resp_buf), &resp) != 0 ||
		    coap2oscore(resp.data, resp.offset, oscore, &oscore_len,
				c) != ok ||
		    reply(sock, oscore, oscore_len) < 0) {
			printk("sending the response failed\n");
			continue;
		}
		printk(ask_for_echo ? "OSCORE request received, asked for Echo\n" :
				      "OSCORE request received, response sent\n");
	}
}

int main(void)
{
	BYTE_ARRAY_NEW(prk_out, 32, 32);
	struct context c;
	int sock;

	sock = start_server();
	if (sock < 0) {
		SAMPLE_EXIT(1);
	}
	printk("EDHOC responder / OSCORE server listening on UDP port %d\n",
	       SAMPLE_PORT);

	if (run_edhoc(sock, &prk_out) != ok) {
		printk("EDHOC failed\n");
		SAMPLE_EXIT(1);
	}
	printk("EDHOC completed\n");

	if (init_oscore(&prk_out, &c) != ok) {
		printk("OSCORE context initialization failed\n");
		SAMPLE_EXIT(1);
	}

	serve_oscore(sock, &c);
	zsock_close(sock);
	SAMPLE_EXIT(1);
	return 0;
}
