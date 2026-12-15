/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * SHA-256 optimized for x86_64
 *
 * Copyright 2025 Google LLC
 */
#include <asm/fpu/api.h>
#include <linux/cpufeature.h>

asmlinkage void sha256_transform_ssse3(struct sha256_block_state *state,
				       const u8 *data, size_t nblocks);
asmlinkage void sha256_transform_rorx(struct sha256_block_state *state,
				      const u8 *data, size_t nblocks);
asmlinkage void sha256_ni_transform(struct sha256_block_state *state,
				    const u8 *data, size_t nblocks);

#define PHE_ALIGNMENT 16
static noinline_for_stack void
sha256_blocks_phe(struct sha256_block_state *state,
		  const u8 *data, size_t nblocks)
{
	/*
	 * On Zhaoxin processors, XSHA256 requires the %rdi register
	 * in 64-bit mode (or %edi in 32-bit mode) to point to
	 * a 32-byte, 16-byte-aligned buffer.
	 */
	u8 buf[32 + PHE_ALIGNMENT - 1];
	u8 *dst = PTR_ALIGN(&buf[0], PHE_ALIGNMENT);
	size_t padding = -1;

	memcpy(dst, state, SHA256_DIGEST_SIZE);
	asm volatile(".byte 0xf3,0x0f,0xa6,0xd0" /* REP XSHA256 */
		     : "+a"(padding), "+c"(nblocks), "+S"(data)
		     : "D"(dst)
		     : "memory");
	memcpy(state, dst, SHA256_DIGEST_SIZE);
}

static void sha256_blocks(struct sha256_block_state *state,
			  const u8 *data, size_t nblocks)
{
	if (IS_ENABLED(CONFIG_CPU_SUP_ZHAOXIN) &&
	    cpu_feature_enabled(X86_FEATURE_PHE_EN) &&
	    boot_cpu_data.x86 >= 0x07 &&
	    !cpu_feature_enabled(X86_FEATURE_SHA_NI)) {
		sha256_blocks_phe(state, data, nblocks);
		return;
	}
	if (!cpu_feature_enabled(X86_FEATURE_SSSE3) ||
	    unlikely(!irq_fpu_usable())) {
		sha256_blocks_generic(state, data, nblocks);
		return;
	}
	do {
		/* Allow rescheduling every 4 KiB. */
		size_t n = min_t(size_t, nblocks, 4096 / SHA256_BLOCK_SIZE);

		kernel_fpu_begin_mask(0);
		if (cpu_feature_enabled(X86_FEATURE_SHA_NI))
			sha256_ni_transform(state, data, n);
		else if (cpu_feature_enabled(X86_FEATURE_AVX2) &&
			 cpu_feature_enabled(X86_FEATURE_BMI2))
			sha256_transform_rorx(state, data, n);
		else
			sha256_transform_ssse3(state, data, n);
		kernel_fpu_end();
		data += n * SHA256_BLOCK_SIZE;
		nblocks -= n;
	} while (nblocks);
}

static_assert(offsetof(struct __sha256_ctx, state) == 0);
static_assert(offsetof(struct __sha256_ctx, bytecount) == 32);
static_assert(offsetof(struct __sha256_ctx, buf) == 40);
asmlinkage void sha256_ni_finup2x(const struct __sha256_ctx *ctx,
				  const u8 *data1, const u8 *data2, int len,
				  u8 out1[SHA256_DIGEST_SIZE],
				  u8 out2[SHA256_DIGEST_SIZE]);

#define sha256_finup_2x_arch sha256_finup_2x_arch
static bool sha256_finup_2x_arch(const struct __sha256_ctx *ctx,
				 const u8 *data1, const u8 *data2, size_t len,
				 u8 out1[SHA256_DIGEST_SIZE],
				 u8 out2[SHA256_DIGEST_SIZE])
{
	/*
	 * The assembly requires len >= SHA256_BLOCK_SIZE && len <= INT_MAX.
	 * Further limit len to 65536 to avoid spending too long with preemption
	 * disabled.  (Of course, in practice len is nearly always 4096 anyway.)
	 */
	if (cpu_feature_enabled(X86_FEATURE_SHA_NI) &&
	    len >= SHA256_BLOCK_SIZE && len <= 65536 &&
	    likely(irq_fpu_usable())) {
		kernel_fpu_begin_mask(0);
		sha256_ni_finup2x(ctx, data1, data2, len, out1, out2);
		kernel_fpu_end();
		kmsan_unpoison_memory(out1, SHA256_DIGEST_SIZE);
		kmsan_unpoison_memory(out2, SHA256_DIGEST_SIZE);
		return true;
	}
	return false;
}

static bool sha256_finup_2x_is_optimized_arch(void)
{
	return cpu_feature_enabled(X86_FEATURE_SHA_NI);
}
