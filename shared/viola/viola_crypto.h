/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * YukiZygisk - Internal NIST P-521 verification interface for Viola
 *
 * License: Author's work under Apache-2.0; when used as a kernel module
 * (or linked with the Linux kernel), GPL-2.0 applies for kernel compatibility.
 *
 * Author: Rouyashiki Developers
 */
#ifndef YUKIZYGISK_VIOLA_CRYPTO_H
#define YUKIZYGISK_VIOLA_CRYPTO_H
#include "viola_port.h"
#ifdef __cplusplus
extern "C" {
#endif
#define VIOLA_P521_COORD_SIZE 66u
#define VIOLA_P521_PUBKEY_SIZE 132u
#define VIOLA_P521_SIG_SIZE 132u

int viola_p521_verify(const uint8_t public_xy[VIOLA_P521_PUBKEY_SIZE],
		      const uint8_t sig_rs[VIOLA_P521_SIG_SIZE], const void *m1, size_t n1,
		      const void *m2, size_t n2, const void *m3, size_t n3);
#ifdef __cplusplus
}
#endif
#endif
