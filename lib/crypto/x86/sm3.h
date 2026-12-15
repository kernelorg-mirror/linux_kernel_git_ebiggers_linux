/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * SM3 optimized for x86_64
 *
 * Copyright 2026 Google LLC
 */
#include <asm/fpu/api.h>
#include <linux/cpufeature.h>

asmlinkage void sm3_transform_avx(struct sm3_block_state *state,
				  const u8 *data, size_t nblocks);

static void sm3_blocks(struct sm3_block_state *state,
		       const u8 *data, size_t nblocks)
{
	if (cpu_feature_enabled(X86_FEATURE_AVX) &&
	    cpu_feature_enabled(X86_FEATURE_BMI2) &&
	    likely(irq_fpu_usable())) {
		kernel_fpu_begin_mask(0);
		sm3_transform_avx(state, data, nblocks);
		kernel_fpu_end();
	} else {
		sm3_blocks_generic(state, data, nblocks);
	}
}
