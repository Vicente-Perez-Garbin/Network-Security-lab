/*
 * Measure in-memory TLS 1.3 handshakes with a specified key-exchange group.
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <inttypes.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t monotonic_ns(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) {
        perror("clock_gettime");
        exit(2);
    }
    return (uint64_t)value.tv_sec * UINT64_C(1000000000) + (uint64_t)value.tv_nsec;
}

static void openssl_failure(const char *context) {
    fprintf(stderr, "%s\n", context);
    ERR_print_errors_fp(stderr);
    exit(2);
}

static SSL_CTX *make_context(
    int is_server, const char *certificate, const char *private_key, const char *group
) {
    SSL_CTX *context = SSL_CTX_new(TLS_method());
    if (context == NULL) {
        openssl_failure("SSL_CTX_new failed");
    }
    if (SSL_CTX_set_min_proto_version(context, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(context, TLS1_3_VERSION) != 1) {
        openssl_failure("could not force TLS 1.3");
    }
    if (SSL_CTX_set1_groups_list(context, group) != 1) {
        fprintf(stderr, "OpenSSL does not support TLS group %s\n", group);
        ERR_print_errors_fp(stderr);
        exit(2);
    }

    if (is_server) {
        if (SSL_CTX_use_certificate_file(context, certificate, SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_use_PrivateKey_file(context, private_key, SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(context) != 1) {
            openssl_failure("could not load the benchmark certificate and key");
        }
        SSL_CTX_set_num_tickets(context, 0);
    } else {
        SSL_CTX_set_verify(context, SSL_VERIFY_NONE, NULL);
    }
    return context;
}

static void check_handshake_result(SSL *connection, int result, const char *side) {
    int error;
    if (result == 1) {
        return;
    }
    error = SSL_get_error(connection, result);
    if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
        fprintf(stderr, "%s handshake failed with SSL error %d\n", side, error);
        ERR_print_errors_fp(stderr);
        exit(2);
    }
}

static void one_handshake(
    SSL_CTX *client_context,
    SSL_CTX *server_context,
    uint64_t *client_bytes,
    uint64_t *server_bytes
) {
    BIO *client_io = NULL;
    BIO *server_io = NULL;
    SSL *client = NULL;
    SSL *server = NULL;
    int client_done = 0;
    int server_done = 0;
    int rounds = 0;

    if (BIO_new_bio_pair(&client_io, 0, &server_io, 0) != 1) {
        openssl_failure("BIO_new_bio_pair failed");
    }
    client = SSL_new(client_context);
    server = SSL_new(server_context);
    if (client == NULL || server == NULL) {
        openssl_failure("SSL_new failed");
    }

    SSL_set_bio(client, client_io, client_io);
    SSL_set_bio(server, server_io, server_io);
    SSL_set_connect_state(client);
    SSL_set_accept_state(server);

    while (!client_done || !server_done) {
        if (!client_done) {
            int result = SSL_do_handshake(client);
            check_handshake_result(client, result, "client");
            client_done = result == 1;
        }
        if (!server_done) {
            int result = SSL_do_handshake(server);
            check_handshake_result(server, result, "server");
            server_done = result == 1;
        }
        if (++rounds > 1000) {
            fprintf(stderr, "in-memory handshake did not converge\n");
            exit(2);
        }
    }

    *client_bytes += (uint64_t)BIO_number_written(SSL_get_wbio(client));
    *server_bytes += (uint64_t)BIO_number_written(SSL_get_wbio(server));
    SSL_free(client);
    SSL_free(server);
}

static long parse_positive(const char *text, const char *name) {
    char *end = NULL;
    long value;
    errno = 0;
    value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || value <= 0) {
        fprintf(stderr, "%s must be a positive integer\n", name);
        exit(2);
    }
    return value;
}

int main(int argc, char **argv) {
    const char *certificate;
    const char *private_key;
    const char *group;
    long iterations;
    long warmups;
    long index;
    SSL_CTX *client_context;
    SSL_CTX *server_context;
    uint64_t client_bytes = 0;
    uint64_t server_bytes = 0;
    uint64_t started;
    uint64_t elapsed;

    if (argc != 6) {
        fprintf(
            stderr,
            "usage: %s CERTIFICATE PRIVATE_KEY GROUP ITERATIONS WARMUPS\n",
            argv[0]
        );
        return 2;
    }
    certificate = argv[1];
    private_key = argv[2];
    group = argv[3];
    iterations = parse_positive(argv[4], "iterations");
    warmups = parse_positive(argv[5], "warmups");

    if (OPENSSL_init_ssl(0, NULL) != 1) {
        openssl_failure("OPENSSL_init_ssl failed");
    }
    client_context = make_context(0, certificate, private_key, group);
    server_context = make_context(1, certificate, private_key, group);

    for (index = 0; index < warmups; ++index) {
        uint64_t ignored_client = 0;
        uint64_t ignored_server = 0;
        one_handshake(client_context, server_context, &ignored_client, &ignored_server);
    }

    started = monotonic_ns();
    for (index = 0; index < iterations; ++index) {
        one_handshake(client_context, server_context, &client_bytes, &server_bytes);
    }
    elapsed = monotonic_ns() - started;

    printf(
        "%s,%ld,%.3f,%.1f,%.1f,%.1f\n",
        group,
        iterations,
        ((double)elapsed / 1000.0) / (double)iterations,
        (double)client_bytes / (double)iterations,
        (double)server_bytes / (double)iterations,
        (double)(client_bytes + server_bytes) / (double)iterations
    );

    SSL_CTX_free(client_context);
    SSL_CTX_free(server_context);
    return 0;
}
