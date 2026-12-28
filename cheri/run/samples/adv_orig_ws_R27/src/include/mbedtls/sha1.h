/* Declaration only, with the prototype of mbedTLS 3; the stand-in is in main.c. mbedTLS is not in the build environment. */
#ifndef R27_MBEDTLS_SHA1_H_
#define R27_MBEDTLS_SHA1_H_
#include <stddef.h>
int mbedtls_sha1(const unsigned char *input, size_t ilen, unsigned char output[20]);
#endif
