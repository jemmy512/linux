// SPDX-License-Identifier: GPL-2.0
/*
 * Helper routines for building identity mapping page tables. This is
 * included by both the compressed kernel and the regular kernel.
 */
#include <linux/pagewalk.h>

static void free_pte(struct x86_mapping_info *info, pmd_t *pmd)
{
	pte_t *pte = pte_offset_kernel(pmd, 0);

	info->free_pgt_page(pte, info->context);
}

static void free_pmd(struct x86_mapping_info *info, pud_t *pud)
{
	pmd_t *pmd = pmd_offset(pud, 0);
	int i;

	for (i = 0; i < PTRS_PER_PMD; i++) {
		if (!pmd_present(pmd[i]))
			continue;

		if (pmd_leaf(pmd[i]))
			continue;

		free_pte(info, &pmd[i]);
	}

	info->free_pgt_page(pmd, info->context);
}

static void free_pud(struct x86_mapping_info *info, p4d_t *p4d)
{
	pud_t *pud = pud_offset(p4d, 0);
	int i;

	for (i = 0; i < PTRS_PER_PUD; i++) {
		if (!pud_present(pud[i]))
			continue;

		if (pud_leaf(pud[i]))
			continue;

		free_pmd(info, &pud[i]);
	}

	info->free_pgt_page(pud, info->context);
}

static void free_p4d(struct x86_mapping_info *info, pgd_t *pgd)
{
	p4d_t *p4d = p4d_offset(pgd, 0);
	int i;

	for (i = 0; i < PTRS_PER_P4D; i++) {
		if (!p4d_present(p4d[i]))
			continue;

		free_pud(info, &p4d[i]);
	}

	if (pgtable_l5_enabled())
		info->free_pgt_page(p4d, info->context);
}

void kernel_ident_mapping_free(struct x86_mapping_info *info, pgd_t *pgd)
{
	int i;

	for (i = 0; i < PTRS_PER_PGD; i++) {
		if (!pgd_present(pgd[i]))
			continue;

		free_p4d(info, &pgd[i]);
	}

	info->free_pgt_page(pgd, info->context);
}

static void ident_pmd_init(struct x86_mapping_info *info, pmd_t *pmd_page,
			   unsigned long addr, unsigned long end)
{
	addr &= PMD_MASK;
	for (; addr < end; addr += PMD_SIZE) {
		pmd_t *pmd = pmd_page + pmd_index(addr);

		if (pmd_present(*pmd))
			continue;

		set_pmd(pmd, __pmd((addr - info->offset) | info->page_flag));
	}
}

struct ident_ptw_ctx {
	struct x86_mapping_info *info;
	p4d_t *new_p4d;
	pud_t *new_pud;
	bool error;
};

static int ident_ptw_p4d_enter(pgd_t *pgd, unsigned long addr,
			       unsigned long end, p4d_t **p4dp, void *data)
{
	struct ident_ptw_ctx *ctx = data;
	struct x86_mapping_info *info = ctx->info;
	p4d_t *p4d_page;

	if (pgd_present(*pgd)) {
		ctx->new_p4d = NULL;
		*p4dp = p4d_offset(pgd, addr);
		return PTW_DESCEND;
	}

	p4d_page = (p4d_t *)info->alloc_pgt_page(info->context);
	if (!p4d_page) {
		ctx->error = true;
		return -ENOMEM;
	}
	ctx->new_p4d = p4d_page;
	*p4dp = p4d_page + p4d_index(addr);
	return PTW_DESCEND;
}

static void ident_ptw_p4d_exit(pgd_t *pgd, unsigned long start,
			       unsigned long end, void *data)
{
	struct ident_ptw_ctx *ctx = data;
	struct x86_mapping_info *info = ctx->info;
	p4d_t *p4d = ctx->new_p4d;

	if (!p4d || ctx->error)
		return;
	if (pgtable_l5_enabled()) {
		set_pgd(pgd, __pgd(__pa(p4d) | info->kernpg_flag |
				   _PAGE_NOPTISHADOW));
	} else {
		/*
		 * With p4d folded, pgd is equal to p4d.
		 * The pgd entry has to point to the pud page table in this case.
		 */
		pud_t *pud = pud_offset(p4d, 0);

		set_pgd(pgd, __pgd(__pa(pud) | info->kernpg_flag |
				   _PAGE_NOPTISHADOW));
	}
}

static int ident_ptw_pud_enter(p4d_t *p4d, unsigned long addr,
			       unsigned long end, pud_t **pudp, void *data)
{
	struct ident_ptw_ctx *ctx = data;
	struct x86_mapping_info *info = ctx->info;
	pud_t *pud_page;

	if (p4d_present(*p4d)) {
		ctx->new_pud = NULL;
		*pudp = pud_offset(p4d, addr);
		return PTW_DESCEND;
	}

	pud_page = (pud_t *)info->alloc_pgt_page(info->context);
	if (!pud_page) {
		ctx->error = true;
		return -ENOMEM;
	}
	ctx->new_pud = pud_page;
	*pudp = pud_page + pud_index(addr);
	return PTW_DESCEND;
}

static int ident_ptw_pud_step(pud_t *pud, unsigned long addr,
			      unsigned long next, void *data)
{
	struct ident_ptw_ctx *ctx = data;
	struct x86_mapping_info *info = ctx->info;
	bool use_gbpage;
	pmd_t *pmd;

	/* if this is already a gbpage, this portion is already mapped */
	if (pud_leaf(*pud))
		return PTW_CONTINUE;

	/* Is using a gbpage allowed? */
	use_gbpage = info->direct_gbpages;

	/* Don't use gbpage if it maps more than the requested region. */
	/* at the beginning: */
	use_gbpage &= ((addr & ~PUD_MASK) == 0);
	/* ... or at the end: */
	use_gbpage &= ((next & ~PUD_MASK) == 0);

	/* Never overwrite existing mappings */
	use_gbpage &= !pud_present(*pud);

	if (use_gbpage) {
		set_pud(pud, __pud((addr - info->offset) | info->page_flag));
		return PTW_CONTINUE;
	}

	if (pud_present(*pud)) {
		pmd = pmd_offset(pud, 0);
		ident_pmd_init(info, pmd, addr, next);
		return PTW_CONTINUE;
	}
	pmd = (pmd_t *)info->alloc_pgt_page(info->context);
	if (!pmd) {
		ctx->error = true;
		return -ENOMEM;
	}
	ident_pmd_init(info, pmd, addr, next);
	set_pud(pud, __pud(__pa(pmd) | info->kernpg_flag));
	return PTW_DESCEND;
}

static void ident_ptw_pud_exit(p4d_t *p4d, unsigned long start,
			       unsigned long end, void *data)
{
	struct ident_ptw_ctx *ctx = data;
	struct x86_mapping_info *info = ctx->info;
	pud_t *pud = ctx->new_pud;

	if (!pud || ctx->error)
		return;
	set_p4d(p4d, __p4d(__pa(pud) | info->kernpg_flag | _PAGE_NOPTISHADOW));
}

int kernel_ident_mapping_init(struct x86_mapping_info *info, pgd_t *pgd_page,
			      unsigned long pstart, unsigned long pend)
{
	unsigned long addr = pstart + info->offset;
	unsigned long end = pend + info->offset;
	/* Local struct on stack avoids relocations in x86 boot stub */
	const struct ptw_ops ops = {
		.p4d_enter	= ident_ptw_p4d_enter,
		.p4d_exit	= ident_ptw_p4d_exit,
		.pud_enter	= ident_ptw_pud_enter,
		.pud_step	= ident_ptw_pud_step,
		.pud_exit	= ident_ptw_pud_exit,
	};
	struct ident_ptw_ctx ctx = {
		.info	= info,
	};

	/* Set the default pagetable flags if not supplied */
	if (!info->kernpg_flag)
		info->kernpg_flag = _KERNPG_TABLE;

	/* Filter out unsupported __PAGE_KERNEL_* bits: */
	info->kernpg_flag &= __default_kernel_pte_mask;

	if (addr >= end)
		return 0;
	return ptw_range(pgd_page + pgd_index(addr), addr, end, &ops, &ctx);
}
