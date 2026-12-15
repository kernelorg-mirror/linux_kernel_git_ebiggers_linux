/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * x86-optimized SHA-512 block function
 *
 * Copyright 2025 Google LLC
 */
#include <asm/fpu/api.h>
#include <linux/cpufeature.h>

asmlinkage void sha512_transform_ssse3(struct sha512_block_state *state,
				       const u8 *data, size_t nblocks);
asmlinkage void sha512_transform_rorx(struct sha512_block_state *state,
				      const u8 *data, size_t nblocks);

static void sha512_blocks(struct sha512_block_state *state,
			  const u8 *data, size_t nblocks)
{
	if (!cpu_feature_enabled(X86_FEATURE_SSSE3) ||
	    unlikely(!irq_fpu_usable())) {
		sha512_blocks_generic(state, data, nblocks);
		return;
	}
	do {
		/* Allow rescheduling every 4 KiB. */
		size_t n = min_t(size_t, nblocks, 4096 / SHA512_BLOCK_SIZE);

		kernel_fpu_begin_mask(0);
		if (cpu_feature_enabled(X86_FEATURE_AVX2) &&
		    cpu_feature_enabled(X86_FEATURE_BMI2))
			sha512_transform_rorx(state, data, n);
		else
			sha512_transform_ssse3(state, data, n);
		kernel_fpu_end();
		data += n * SHA512_BLOCK_SIZE;
		nblocks -= n;
	} while (nblocks);
}
