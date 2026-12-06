/* SPDX-License-Identifier: Apache-2.0 OR GPL-2.0 */
/*
 * YukiZygisk - Isolated libecc SECP521R1 and SHA-512 backend for Viola
 *
 * License: Author's work under Apache-2.0; when used as a kernel module
 * (or linked with the Linux kernel), GPL-2.0 applies for kernel compatibility.
 *
 * Author: Rouyashiki Developers
 */
/* Vendored libecc files retain their original BSD-2-Clause / GPL-2.0 notices.
 */
#ifdef _WIN32
#define _CRT_RAND_S
#elif !defined(__KERNEL__)
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "viola.h"
#include "viola_crypto.h"

#ifdef __KERNEL__
#include <linux/kernel.h>
#include <linux/random.h>
#include <linux/slab.h>
#define u8 viola_ecc_u8
#define u16 viola_ecc_u16
#define u32 viola_ecc_u32
#define u64 viola_ecc_u64
#else
#ifndef WITH_STDLIB
#define WITH_STDLIB
#endif
#ifdef _WIN32
#include <stdlib.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/random.h>
#endif
#endif
#endif

#define WITH_LIBECC_CONFIG_OVERRIDE
#define WITH_CURVE_SECP521R1
#define WITH_HASH_SHA512
#define USE_SMALL_STACK
#ifndef WORDSIZE
#define WORDSIZE 64
#endif
#define NN_CONSISTENCY_CHECK

/* Namespace remaining uninit and consistency-probe symbols so LKM and
 * userspace links never collide with external objects.
 */
#define nn_uninit viola_ecc_nn_uninit
#define fp_uninit viola_ecc_fp_uninit
#define aff_pt_uninit viola_ecc_aff_pt_uninit
#define aff_pt_edwards_uninit viola_ecc_aff_pt_edwards_uninit
#define aff_pt_montgomery_uninit viola_ecc_aff_pt_montgomery_uninit
#define ec_edwards_crv_uninit viola_ecc_ec_edwards_crv_uninit
#define ec_montgomery_crv_uninit viola_ecc_ec_montgomery_crv_uninit
#define ec_shortw_crv_uninit viola_ecc_ec_shortw_crv_uninit
#define prj_pt_uninit viola_ecc_prj_pt_uninit
#define nn_consistency_check_maxbitlen_521_wordsize_64_complete_formulas_64    \
  viola_ecc_nn_consistency_check

#if !defined(__KERNEL__) && !defined(_WIN32) &&                                \
    (defined(__clang__) || defined(__GNUC__))
#pragma GCC visibility push(hidden)
#endif

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#endif

/* clang-format off */
/* Pre-declare libecc APIs with internal linkage via ATTRIBUTE_WARN_UNUSED_RET
 * before compiling their definitions in this single translation unit, allowing
 * dead-code elimination even under relocatable kernel module links (ld -r).
 */
#include <libecc/words/types.h>
#include <libecc/words/words.h>

#undef ATTRIBUTE_WARN_UNUSED_RET
#define ATTRIBUTE_WARN_UNUSED_RET static
#include <libecc/external_deps/rand.h>
#include <libecc/utils/utils.h>
#include <libecc/utils/utils_rand.h>
#include "vendor/libecc/src/utils/utils_rand.h"
#include <libecc/hash/sha512_core.h>
#include <libecc/hash/sha512.h>
#undef ATTRIBUTE_WARN_UNUSED_RET
#define ATTRIBUTE_WARN_UNUSED_RET

#include <libecc/nn/nn_config.h>

#undef ATTRIBUTE_WARN_UNUSED_RET
#define ATTRIBUTE_WARN_UNUSED_RET static
#include <libecc/nn/nn.h>
#include <libecc/nn/nn_add.h>
#include <libecc/nn/nn_div_public.h>
#include "vendor/libecc/src/nn/nn_div.h"

static int nn_rshift_fixedlen(nn_t out, nn_src_t in, bitcnt_t cnt);
static int nn_rshift(nn_t out, nn_src_t in, bitcnt_t cnt);
static int nn_lshift_fixedlen(nn_t out, nn_src_t in, bitcnt_t cnt);
static int nn_lshift(nn_t out, nn_src_t in, bitcnt_t cnt);
static int nn_rrot(nn_t out, nn_src_t in, bitcnt_t cnt, bitcnt_t bitlen);
static int nn_lrot(nn_t out, nn_src_t in, bitcnt_t cnt, bitcnt_t bitlen);
static int nn_xor(nn_t B, nn_src_t C, nn_src_t A);
static int nn_or(nn_t B, nn_src_t C, nn_src_t A);
static int nn_and(nn_t B, nn_src_t C, nn_src_t A);
static int nn_not(nn_t B, nn_src_t A);
static int nn_clz(nn_src_t A, bitcnt_t *lz);
static int nn_bitlen(nn_src_t A, bitcnt_t *blen);
static int nn_getbit(nn_src_t in, bitcnt_t bit, u8 *bitval);
#undef ATTRIBUTE_WARN_UNUSED_RET
#define ATTRIBUTE_WARN_UNUSED_RET
#include <libecc/nn/nn_logical.h>
#undef ATTRIBUTE_WARN_UNUSED_RET
#define ATTRIBUTE_WARN_UNUSED_RET static

#include <libecc/nn/nn_mod_pow.h>
#include <libecc/nn/nn_modinv.h>
#include <libecc/nn/nn_mul_public.h>
#include "vendor/libecc/src/nn/nn_mul.h"
#include <libecc/nn/nn_mul_redc1.h>
#include <libecc/nn/nn_rand.h>
#include <libecc/fp/fp.h>
#include <libecc/fp/fp_add.h>
#include <libecc/fp/fp_montgomery.h>
#include <libecc/fp/fp_mul.h>
#include <libecc/fp/fp_mul_redc1.h>
#include <libecc/fp/fp_pow.h>
#include <libecc/fp/fp_rand.h>
#include <libecc/fp/fp_sqrt.h>
#include <libecc/curves/ec_montgomery.h>
#include <libecc/curves/ec_edwards.h>
#include <libecc/curves/ec_shortw.h>
#include <libecc/curves/aff_pt.h>
#include <libecc/curves/prj_pt.h>
#include <libecc/curves/known/ec_params_secp521r1.h>
#include <libecc/curves/ec_params.h>
#include <libecc/curves/curves.h>

#undef ATTRIBUTE_WARN_UNUSED_RET
#define ATTRIBUTE_WARN_UNUSED_RET

#include "vendor/libecc/src/nn/nn.c"
#include "vendor/libecc/src/nn/nn_add.c"
#include "vendor/libecc/src/nn/nn_div.c"
#include "vendor/libecc/src/nn/nn_logical.c"
#include "vendor/libecc/src/nn/nn_mod_pow.c"
#include "vendor/libecc/src/nn/nn_modinv.c"
#include "vendor/libecc/src/nn/nn_mul.c"
#include "vendor/libecc/src/nn/nn_mul_redc1.c"
#include "vendor/libecc/src/nn/nn_rand.c"
#include "vendor/libecc/src/fp/fp.c"
#include "vendor/libecc/src/fp/fp_add.c"
#include "vendor/libecc/src/fp/fp_montgomery.c"
#include "vendor/libecc/src/fp/fp_mul.c"
#include "vendor/libecc/src/fp/fp_mul_redc1.c"
#include "vendor/libecc/src/fp/fp_pow.c"
#include "vendor/libecc/src/fp/fp_rand.c"
#include "vendor/libecc/src/fp/fp_sqrt.c"
#include "vendor/libecc/src/curves/aff_pt.c"
#include "vendor/libecc/src/curves/aff_pt_edwards.c"
#include "vendor/libecc/src/curves/aff_pt_montgomery.c"
#include "vendor/libecc/src/curves/curves.c"
#include "vendor/libecc/src/curves/ec_edwards.c"
#include "vendor/libecc/src/curves/ec_montgomery.c"
#include "vendor/libecc/src/curves/ec_params.c"
#include "vendor/libecc/src/curves/ec_shortw.c"
#include "vendor/libecc/src/curves/prj_pt.c"
#include "vendor/libecc/src/hash/sha512.c"
#include "vendor/libecc/src/hash/sha512_core.c"
#include "vendor/libecc/src/utils/utils.c"
#include "vendor/libecc/src/utils/utils_rand.c"
/* clang-format on */

/* libecc randomizes projective coordinates during scalar multiplication. */
int get_random(unsigned char *buf, u16 len) {
  if (!buf)
    return -1;
  if (!len)
    return 0;
#ifdef __KERNEL__
  get_random_bytes(buf, len);
  return 0;
#elif defined(_WIN32)
  u16 done = 0;
  while (done < len) {
    unsigned int word = 0;
    u16 take = (u16)(len - done > sizeof(word) ? sizeof(word) : len - done);
    if (rand_s(&word))
      return -1;
    memcpy(buf + done, &word, take);
    done = (u16)(done + take);
  }
  return 0;
#else
  u16 done = 0;
#ifdef __linux__
  while (done < len) {
    ssize_t got = getrandom(buf + done, (size_t)(len - done), 0);
    if (got < 0) {
      if (errno == EINTR)
        continue;
      if (errno == ENOSYS)
        break;
      return -1;
    }
    if (got == 0)
      return -1;
    done = (u16)(done + (u16)got);
  }
  if (done == len)
    return 0;
#endif
  int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return -1;
  while (done < len) {
    ssize_t got = read(fd, buf + done, (size_t)(len - done));
    if (got < 0 && errno == EINTR)
      continue;
    if (got <= 0) {
      close(fd);
      return -1;
    }
    done = (u16)(done + (u16)got);
  }
  close(fd);
  return 0;
#endif
}

static int nn_is_initialized(nn_src_t A) { return !nn_check_initialized(A); }

/* Keep parameter import out-of-line so its stack temporaries do not overlap
 * scalar multiplication frames inside viola_p521_verify.
 */
static
#if defined(__clang__) || defined(__GNUC__)
    __attribute__((__noinline__))
#endif
    int viola_import_p521(ec_params *params) {
  return import_params(params, &secp521r1_str_params);
}

#if !defined(__KERNEL__) && !defined(_WIN32) &&                                \
    (defined(__clang__) || defined(__GNUC__))
#pragma GCC visibility pop
#endif

_Static_assert(sizeof(struct viola_sha512_ctx) == sizeof(sha512_context),
               "viola_sha512_ctx size must match libecc sha512_context");
_Static_assert(_Alignof(struct viola_sha512_ctx) >= _Alignof(sha512_context),
               "viola_sha512_ctx alignment must cover libecc sha512_context");

void viola_sha512_init(struct viola_sha512_ctx *ctx) {
  sha512_context inner;
  if (!ctx)
    return;
  memset(&inner, 0, sizeof(inner));
  IGNORE_RET_VAL(sha512_init(&inner));
  memcpy(ctx, &inner, sizeof(inner));
  local_memset(&inner, 0, sizeof(inner));
}

void viola_sha512_update(struct viola_sha512_ctx *ctx, const void *data,
                         size_t size) {
  sha512_context inner;
  const u8 *cursor = (const u8 *)data;
  if (!ctx || (!cursor && size))
    return;
  memcpy(&inner, ctx, sizeof(inner));
  while (size) {
    u32 chunk = size > 0x40000000u ? 0x40000000u : (u32)size;
    IGNORE_RET_VAL(sha512_update(&inner, cursor, chunk));
    cursor += chunk;
    size -= chunk;
  }
  memcpy(ctx, &inner, sizeof(inner));
  local_memset(&inner, 0, sizeof(inner));
}

void viola_sha512_final(struct viola_sha512_ctx *ctx,
                        uint8_t out[VIOLA_DIGEST_SIZE]) {
  sha512_context inner;
  if (!ctx || !out)
    return;
  memcpy(&inner, ctx, sizeof(inner));
  if (sha512_final(&inner, out))
    memset(out, 0, VIOLA_DIGEST_SIZE);
  local_memset(&inner, 0, sizeof(inner));
  local_memset(ctx, 0, sizeof(*ctx));
}

int viola_verify64(const uint8_t a[VIOLA_DIGEST_SIZE],
                   const uint8_t b[VIOLA_DIGEST_SIZE]) {
  int equal = 0;
  if (!a || !b)
    return -1;
  if (are_equal(a, b, VIOLA_DIGEST_SIZE, &equal))
    return -1;
  return equal ? 0 : -1;
}

struct viola_p521_workspace {
  ec_params params;
  prj_pt Y;
  prj_pt uG;
  prj_pt vY;
  nn r;
  nn s;
  nn e;
  nn sinv;
  nn uv;
  nn r_prime;
  struct viola_sha512_ctx hctx;
  uint8_t digest[VIOLA_DIGEST_SIZE];
};

int viola_p521_verify(const uint8_t public_xy[VIOLA_P521_PUBKEY_SIZE],
                      const uint8_t sig_rs[VIOLA_P521_SIG_SIZE], const void *m1,
                      size_t n1, const void *m2, size_t n2, const void *m3,
                      size_t n3) {
  struct viola_p521_workspace *ws;
#ifndef __KERNEL__
  struct viola_p521_workspace stack_ws;
#endif
  nn_src_t q;
  int iz1 = 1, iz2 = 1, cmp1 = 0, cmp2 = 0, iszero = 1, cmp = -1, ret = -1;

  if (!public_xy || !sig_rs || (!m1 && n1) || (!m2 && n2) || (!m3 && n3))
    return -1;
#ifdef __KERNEL__
  ws = kzalloc(sizeof(*ws), GFP_KERNEL);
  if (!ws)
    return -1;
#else
  memset(&stack_ws, 0, sizeof(stack_ws));
  ws = &stack_ws;
#endif
  q = &ws->params.ec_gen_order;
  if (viola_import_p521(&ws->params) ||
      prj_pt_import_from_aff_buf(&ws->Y, public_xy, VIOLA_P521_PUBKEY_SIZE,
                                 &ws->params.ec_curve) ||
      nn_init_from_buf(&ws->r, sig_rs, VIOLA_P521_COORD_SIZE) ||
      nn_init_from_buf(&ws->s, sig_rs + VIOLA_P521_COORD_SIZE,
                       VIOLA_P521_COORD_SIZE) ||
      nn_iszero(&ws->r, &iz1) || nn_iszero(&ws->s, &iz2) ||
      nn_cmp(&ws->r, q, &cmp1) || nn_cmp(&ws->s, q, &cmp2) || iz1 ||
      cmp1 >= 0 || iz2 || cmp2 >= 0)
    goto out;

  viola_sha512_init(&ws->hctx);
  viola_sha512_update(&ws->hctx, m1, n1);
  viola_sha512_update(&ws->hctx, m2, n2);
  viola_sha512_update(&ws->hctx, m3, n3);
  viola_sha512_final(&ws->hctx, ws->digest);

  if (nn_init_from_buf(&ws->e, ws->digest, VIOLA_DIGEST_SIZE) ||
      nn_mod(&ws->e, &ws->e, q) || nn_modinv(&ws->sinv, &ws->s, q) ||
      nn_mod_mul(&ws->uv, &ws->e, &ws->sinv, q) ||
      prj_pt_mul(&ws->uG, &ws->uv, &ws->params.ec_gen) ||
      nn_mod_mul(&ws->uv, &ws->r, &ws->sinv, q) ||
      prj_pt_mul(&ws->vY, &ws->uv, &ws->Y) ||
      prj_pt_add(&ws->uG, &ws->uG, &ws->vY) ||
      prj_pt_iszero(&ws->uG, &iszero) || iszero ||
      prj_pt_unique(&ws->uG, &ws->uG) ||
      nn_mod(&ws->r_prime, &ws->uG.X.fp_val, q) ||
      nn_cmp(&ws->r_prime, &ws->r, &cmp) || cmp != 0)
    goto out;

  ret = 0;
out:
#ifdef __KERNEL__
  kfree_sensitive(ws);
#else
  local_memset(&stack_ws, 0, sizeof(stack_ws));
#endif
  return ret;
}

#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
