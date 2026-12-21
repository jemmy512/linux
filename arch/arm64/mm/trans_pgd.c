// SPDX-License-Identifier: GPL-2.0

/*
 * Transitional page tables for kexec and hibernate
 *
 * This file derived from: arch/arm64/kernel/hibernate.c
 *
 * Copyright (c) 2021, Microsoft Corporation.
 * Pasha Tatashin <pasha.tatashin@soleen.com>
 *
 */

/*
 * Transitional tables are used during system transferring from one world to
 * another: such as during hibernate restore, and kexec reboots. During these
 * phases one cannot rely on page table not being overwritten. This is because
 * hibernate and kexec can overwrite the current page tables during transition.
 */

#include <asm/trans_pgd.h>
#include <asm/pgalloc.h>
#include <asm/pgtable.h>
#include <linux/suspend.h>
#include <linux/bug.h>
#include <linux/mm.h>
#include <linux/mmzone.h>
#include <linux/pagewalk.h>
#include <linux/kfence.h>

static void *trans_alloc(struct trans_pgd_info *info)
{
	return info->trans_alloc_page(info->trans_alloc_arg);
}

static int copy_pte(struct trans_pgd_info *info, pmd_t *dst_pmdp,
		    pmd_t *src_pmdp, unsigned long start, unsigned long end)
{
	pte_t *src_ptep;
	pte_t *dst_ptep;
	unsigned long addr = start;

	dst_ptep = trans_alloc(info);
	if (!dst_ptep)
		return -ENOMEM;
	pmd_populate_kernel(NULL, dst_pmdp, dst_ptep);
	dst_ptep = pte_offset_kernel(dst_pmdp, start);

	src_ptep = pte_offset_kernel(src_pmdp, start);
	do {
		pte_t pte = __ptep_get(src_ptep);

		if (pte_none(pte))
			continue;
		__set_pte(dst_ptep, pte_mkvalid_k(pte_mkwrite_novma(pte)));
	} while (dst_ptep++, src_ptep++, addr += PAGE_SIZE, addr != end);

	return 0;
}

struct trans_pgd_ptw_ctx {
	struct trans_pgd_info *info;
	pgd_t *dst_pgdp;
	p4d_t *dst_p4dp;
	pud_t *dst_pudp;
	pmd_t *dst_pmdp;
};

static int trans_pgd_ptw_pgd_step(pgd_t *src_pgdp, unsigned long addr,
				  unsigned long next, void *data)
{
	if (pgd_none(READ_ONCE(*src_pgdp)))
		return PTW_CONTINUE;
	return PTW_DESCEND;
}

static void trans_pgd_ptw_pgd_post(pgd_t *src_pgdp, unsigned long addr,
				   unsigned long next, void *data)
{
	struct trans_pgd_ptw_ctx *ctx = data;

	ctx->dst_pgdp++;
}

static int trans_pgd_ptw_p4d_enter(pgd_t *src_pgdp, unsigned long addr,
				   unsigned long end, p4d_t **p4dpp, void *data)
{
	struct trans_pgd_ptw_ctx *ctx = data;
	p4d_t *dst_p4dp;

	if (pgd_none(READ_ONCE(*ctx->dst_pgdp))) {
		dst_p4dp = trans_alloc(ctx->info);
		if (!dst_p4dp)
			return -ENOMEM;
		pgd_populate(NULL, ctx->dst_pgdp, dst_p4dp);
	}
	ctx->dst_p4dp = p4d_offset(ctx->dst_pgdp, addr);
	return PTW_DESCEND;
}

static int trans_pgd_ptw_p4d_step(p4d_t *src_p4dp, unsigned long addr,
				  unsigned long next, void *data)
{
	if (p4d_none(READ_ONCE(*src_p4dp)))
		return PTW_CONTINUE;
	return PTW_DESCEND;
}

static void trans_pgd_ptw_p4d_post(p4d_t *src_p4dp, unsigned long addr,
				   unsigned long next, void *data)
{
	struct trans_pgd_ptw_ctx *ctx = data;

	ctx->dst_p4dp++;
}

static int trans_pgd_ptw_pud_enter(p4d_t *src_p4dp, unsigned long addr,
				   unsigned long end, pud_t **pudpp, void *data)
{
	struct trans_pgd_ptw_ctx *ctx = data;
	pud_t *dst_pudp;

	if (p4d_none(READ_ONCE(*ctx->dst_p4dp))) {
		dst_pudp = trans_alloc(ctx->info);
		if (!dst_pudp)
			return -ENOMEM;
		p4d_populate(NULL, ctx->dst_p4dp, dst_pudp);
	}
	ctx->dst_pudp = pud_offset(ctx->dst_p4dp, addr);
	return PTW_DESCEND;
}

static int trans_pgd_ptw_pud_step(pud_t *src_pudp, unsigned long addr,
				  unsigned long next, void *data)
{
	struct trans_pgd_ptw_ctx *ctx = data;
	pud_t pud = READ_ONCE(*src_pudp);

	if (pud_none(pud))
		return PTW_CONTINUE;
	if (!pud_table(pud)) {
		set_pud(ctx->dst_pudp, pud_mkvalid_k(pud_mkwrite_novma(pud)));
		return PTW_CONTINUE;
	}
	return PTW_DESCEND;
}

static void trans_pgd_ptw_pud_post(pud_t *src_pudp, unsigned long addr,
				   unsigned long next, void *data)
{
	struct trans_pgd_ptw_ctx *ctx = data;

	ctx->dst_pudp++;
}

static int trans_pgd_ptw_pmd_enter(pud_t *src_pudp, unsigned long addr,
				   unsigned long end, pmd_t **pmdpp, void *data)
{
	struct trans_pgd_ptw_ctx *ctx = data;
	pmd_t *dst_pmdp;

	if (pud_none(READ_ONCE(*ctx->dst_pudp))) {
		dst_pmdp = trans_alloc(ctx->info);
		if (!dst_pmdp)
			return -ENOMEM;
		pud_populate(NULL, ctx->dst_pudp, dst_pmdp);
	}
	ctx->dst_pmdp = pmd_offset(ctx->dst_pudp, addr);
	return PTW_DESCEND;
}

static int trans_pgd_ptw_pmd_step(pmd_t *src_pmdp, unsigned long addr,
				  unsigned long next, void *data)
{
	struct trans_pgd_ptw_ctx *ctx = data;
	pmd_t pmd = READ_ONCE(*src_pmdp);

	if (pmd_none(pmd))
		return PTW_CONTINUE;
	if (pmd_table(pmd)) {
		if (copy_pte(ctx->info, ctx->dst_pmdp, src_pmdp, addr, next))
			return -ENOMEM;
	} else {
		set_pmd(ctx->dst_pmdp, pmd_mkvalid_k(pmd_mkwrite_novma(pmd)));
	}
	return PTW_DESCEND;
}

static void trans_pgd_ptw_pmd_post(pmd_t *src_pmdp, unsigned long addr,
				   unsigned long next, void *data)
{
	struct trans_pgd_ptw_ctx *ctx = data;

	ctx->dst_pmdp++;
}

static const struct ptw_ops trans_pgd_ptw_ops = {
	.pgd_step	= trans_pgd_ptw_pgd_step,
	.pgd_post	= trans_pgd_ptw_pgd_post,
	.p4d_enter	= trans_pgd_ptw_p4d_enter,
	.p4d_step	= trans_pgd_ptw_p4d_step,
	.p4d_post	= trans_pgd_ptw_p4d_post,
	.pud_enter	= trans_pgd_ptw_pud_enter,
	.pud_step	= trans_pgd_ptw_pud_step,
	.pud_post	= trans_pgd_ptw_pud_post,
	.pmd_enter	= trans_pgd_ptw_pmd_enter,
	.pmd_step	= trans_pgd_ptw_pmd_step,
	.pmd_post	= trans_pgd_ptw_pmd_post,
};

static int copy_page_tables(struct trans_pgd_info *info, pgd_t *dst_pgdp,
			    unsigned long start, unsigned long end)
{
	struct trans_pgd_ptw_ctx ctx = {
		.info		= info,
		.dst_pgdp	= pgd_offset_pgd(dst_pgdp, start),
	};

	if (start >= end)
		return 0;
	return ptw_range(pgd_offset_k(start), start, end,
			 &trans_pgd_ptw_ops, &ctx);
}

/*
 * Create trans_pgd and copy linear map.
 * info:	contains allocator and its argument
 * dst_pgdp:	new page table that is created, and to which map is copied.
 * start:	Start of the interval (inclusive).
 * end:		End of the interval (exclusive).
 *
 * Returns 0 on success, and -ENOMEM on failure.
 */
int trans_pgd_create_copy(struct trans_pgd_info *info, pgd_t **dst_pgdp,
			  unsigned long start, unsigned long end)
{
	int rc;
	pgd_t *trans_pgd = trans_alloc(info);

	if (!trans_pgd) {
		pr_err("Failed to allocate memory for temporary page tables.\n");
		return -ENOMEM;
	}

	rc = copy_page_tables(info, trans_pgd, start, end);
	if (!rc)
		*dst_pgdp = trans_pgd;

	return rc;
}

/*
 * The page we want to idmap may be outside the range covered by VA_BITS that
 * can be built using the kernel's p?d_populate() helpers. As a one off, for a
 * single page, we build these page tables bottom up and just assume that will
 * need the maximum T0SZ.
 *
 * Returns 0 on success, and -ENOMEM on failure.
 * On success trans_ttbr0 contains page table with idmapped page, t0sz is set to
 * maximum T0SZ for this page.
 */
int trans_pgd_idmap_page(struct trans_pgd_info *info, phys_addr_t *trans_ttbr0,
			 unsigned long *t0sz, void *page)
{
	phys_addr_t dst_addr = virt_to_phys(page);
	unsigned long pfn = __phys_to_pfn(dst_addr);
	int max_msb = (dst_addr & GENMASK(52, 48)) ? 51 : 47;
	int bits_mapped = PAGE_SHIFT - 4;
	unsigned long level_mask, prev_level_entry, *levels[4];
	int this_level, index, level_lsb, level_msb;

	dst_addr &= PAGE_MASK;
	prev_level_entry = pte_val(pfn_pte(pfn, PAGE_KERNEL_ROX));

	for (this_level = 3; this_level >= 0; this_level--) {
		levels[this_level] = trans_alloc(info);
		if (!levels[this_level])
			return -ENOMEM;

		level_lsb = ARM64_HW_PGTABLE_LEVEL_SHIFT(this_level);
		level_msb = min(level_lsb + bits_mapped, max_msb);
		level_mask = GENMASK_ULL(level_msb, level_lsb);

		index = (dst_addr & level_mask) >> level_lsb;
		*(levels[this_level] + index) = prev_level_entry;

		pfn = virt_to_pfn(levels[this_level]);
		prev_level_entry = pte_val(pfn_pte(pfn,
						   __pgprot(PMD_TYPE_TABLE)));

		if (level_msb == max_msb)
			break;
	}

	*trans_ttbr0 = phys_to_ttbr(__pfn_to_phys(pfn));
	*t0sz = TCR_T0SZ(max_msb + 1);

	return 0;
}

/*
 * Create a copy of the vector table so we can call HVC_SET_VECTORS or
 * HVC_SOFT_RESTART from contexts where the table may be overwritten.
 */
int trans_pgd_copy_el2_vectors(struct trans_pgd_info *info,
			       phys_addr_t *el2_vectors)
{
	void *hyp_stub = trans_alloc(info);

	if (!hyp_stub)
		return -ENOMEM;
	*el2_vectors = virt_to_phys(hyp_stub);
	memcpy(hyp_stub, &trans_pgd_stub_vectors, ARM64_VECTOR_TABLE_LEN);
	caches_clean_inval_pou((unsigned long)hyp_stub,
			       (unsigned long)hyp_stub +
			       ARM64_VECTOR_TABLE_LEN);
	dcache_clean_inval_poc((unsigned long)hyp_stub,
			       (unsigned long)hyp_stub +
			       ARM64_VECTOR_TABLE_LEN);

	return 0;
}
