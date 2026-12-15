/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * SHA-1 optimized for x86_64
 *
 * Copyright 2025 Google LLC
 */
#include <asm/fpu/api.h>
#include <linux/cpufeature.h>

asmlinkage void sha1_transform_ssse3(struct sha1_block_state *state,
				     const u8 *data, size_t nblocks);
asmlinkage void sha1_transform_avx(struct sha1_block_state *state,
				   const u8 *data, size_t nblocks);
asmlinkage void sha1_transform_avx2(struct sha1_block_state *state,
				    const u8 *data, size_t nblocks);
asmlinkage void sha1_ni_transform(struct sha1_block_state *state,
				  const u8 *data, size_t nblocks);

#define SHA1_AVX2_BLOCK_OPTSIZE 4 /* optimal 4*64 bytes of SHA1 blocks */

static void sha1_blocks(struct sha1_block_state *state,
			const u8 *data, size_t nblocks)
{
	if (!cpu_feature_enabled(X86_FEATURE_SSSE3) ||
	    unlikely(!irq_fpu_usable())) {
		sha1_blocks_generic(state, data, nblocks);
		return;
	}
	kernel_fpu_begin_mask(0);
	if (cpu_feature_enabled(X86_FEATURE_SHA_NI))
		sha1_ni_transform(state, data, nblocks);
	else if (cpu_feature_enabled(X86_FEATURE_AVX2) &&
		 cpu_feature_enabled(X86_FEATURE_BMI1) &&
		 cpu_feature_enabled(X86_FEATURE_BMI2) &&
		 nblocks >= SHA1_AVX2_BLOCK_OPTSIZE)
		sha1_transform_avx2(state, data, nblocks);
	else if (cpu_feature_enabled(X86_FEATURE_AVX))
		sha1_transform_avx(state, data, nblocks);
	else
		sha1_transform_ssse3(state, data, nblocks);
	kernel_fpu_end();
}
