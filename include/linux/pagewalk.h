/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_PAGEWALK_H
#define _LINUX_PAGEWALK_H

#ifndef BOOT_COMPRESSED_MISC_H
#include <linux/mm.h>
#else
#include <linux/pgtable.h>
#endif

struct address_space;
struct folio;
struct mm_struct;
struct mm_walk;
struct page;
struct vm_area_struct;

/* Locking requirement during a page walk. */
enum page_walk_lock {
	/* mmap_lock should be locked for read to stabilize the vma tree */
	PGWALK_RDLOCK = 0,
	/* vma will be write-locked during the walk */
	PGWALK_WRLOCK = 1,
	/* vma is expected to be already write-locked during the walk */
	PGWALK_WRLOCK_VERIFY = 2,
	/* vma is expected to be already read-locked during the walk */
	PGWALK_VMA_RDLOCK_VERIFY = 3,
};

/**
 * struct mm_walk_ops - callbacks for walk_page_range
 * @pgd_entry:		if set, called for each non-empty PGD (top-level) entry
 * @p4d_entry:		if set, called for each non-empty P4D entry
 * @pud_entry:		if set, called for each non-empty PUD entry
 * @pmd_entry:		if set, called for each non-empty PMD entry
 *			this handler is required to be able to handle
 *			pmd_trans_huge() pmds.  They may simply choose to
 *			split_huge_page() instead of handling it explicitly.
 * @pte_entry:		if set, called for each PTE (lowest-level) entry
 *			including empty ones, except if @install_pte is set.
 *			If @install_pte is set, @pte_entry is called only for
 *			existing PTEs.
 * @pte_hole:		if set, called for each hole at all levels,
 *			depth is -1 if not known, 0:PGD, 1:P4D, 2:PUD, 3:PMD.
 *			Any folded depths (where PTRS_PER_P?D is equal to 1)
 *			are skipped. If @install_pte is specified, this will
 *			not trigger for any populated ranges.
 * @hugetlb_entry:	if set, called for each hugetlb entry. This hook
 *			function is called with the vma lock held, in order to
 *			protect against a concurrent freeing of the pte_t* or
 *			the ptl. In some cases, the hook function needs to drop
 *			and retake the vma lock in order to avoid deadlocks
 *			while calling other functions. In such cases the hook
 *			function must either refrain from accessing the pte or
 *			ptl after dropping the vma lock, or else revalidate
 *			those items after re-acquiring the vma lock and before
 *			accessing them.
 * @test_walk:		caller specific callback function to determine whether
 *			we walk over the current vma or not. Returning 0 means
 *			"do page table walk over the current vma", returning
 *			a negative value means "abort current page table walk
 *			right now" and returning 1 means "skip the current vma"
 *			Note that this callback is not called when the caller
 *			passes in a single VMA as for walk_page_vma().
 * @pre_vma:            if set, called before starting walk on a non-null vma.
 * @post_vma:           if set, called after a walk on a non-null vma, provided
 *                      that @pre_vma and the vma walk succeeded.
 * @install_pte:        if set, missing page table entries are installed and
 *                      thus all levels are always walked in the specified
 *                      range. This callback is then invoked at the PTE level
 *                      (having split any THP pages prior), providing the PTE to
 *                      install. If allocations fail, the walk is aborted. This
 *                      operation is only available for userland memory. Not
 *                      usable for hugetlb ranges.
 *
 * p?d_entry callbacks are called even if those levels are folded on a
 * particular architecture/configuration.
 */
struct mm_walk_ops {
	int (*pgd_entry)(pgd_t *pgd, unsigned long addr,
			 unsigned long next, struct mm_walk *walk);
	int (*p4d_entry)(p4d_t *p4d, unsigned long addr,
			 unsigned long next, struct mm_walk *walk);
	int (*pud_entry)(pud_t *pud, unsigned long addr,
			 unsigned long next, struct mm_walk *walk);
	int (*pmd_entry)(pmd_t *pmd, unsigned long addr,
			 unsigned long next, struct mm_walk *walk);
	int (*pte_entry)(pte_t *pte, unsigned long addr,
			 unsigned long next, struct mm_walk *walk);
	int (*pte_hole)(unsigned long addr, unsigned long next,
			int depth, struct mm_walk *walk);
	int (*hugetlb_entry)(pte_t *pte, unsigned long hmask,
			     unsigned long addr, unsigned long next,
			     struct mm_walk *walk);
	int (*test_walk)(unsigned long addr, unsigned long next,
			struct mm_walk *walk);
	int (*pre_vma)(unsigned long start, unsigned long end,
		       struct mm_walk *walk);
	void (*post_vma)(struct mm_walk *walk);
	int (*install_pte)(unsigned long addr, unsigned long next,
			   pte_t *ptep, struct mm_walk *walk);
	enum page_walk_lock walk_lock;
};

/*
 * Action for pud_entry / pmd_entry callbacks.
 * ACTION_SUBTREE is the default
 */
enum page_walk_action {
	/* Descend to next level, splitting huge pages if needed and possible */
	ACTION_SUBTREE = 0,
	/* Continue to next entry at this level (ignoring any subtree) */
	ACTION_CONTINUE = 1,
	/* Call again for this entry */
	ACTION_AGAIN = 2
};

/**
 * struct mm_walk - walk_page_range data
 * @ops:	operation to call during the walk
 * @mm:		mm_struct representing the target process of page table walk
 * @pgd:	pointer to PGD; only valid with no_vma (otherwise set to NULL)
 * @vma:	vma currently walked (NULL if walking outside vmas)
 * @action:	next action to perform (see enum page_walk_action)
 * @no_vma:	walk ignoring vmas (vma will always be NULL)
 * @private:	private data for callbacks' usage
 *
 * (see the comment on walk_page_range() for more details)
 */
struct mm_walk {
	const struct mm_walk_ops *ops;
	struct mm_struct *mm;
	pgd_t *pgd;
	struct vm_area_struct *vma;
	enum page_walk_action action;
	bool no_vma;
	void *private;
};

int walk_page_range(struct mm_struct *mm, unsigned long start,
		unsigned long end, const struct mm_walk_ops *ops,
		void *private);
int walk_kernel_page_table_range(unsigned long start,
		unsigned long end, const struct mm_walk_ops *ops,
		pgd_t *pgd, void *private);
int walk_kernel_page_table_range_lockless(unsigned long start,
		unsigned long end, const struct mm_walk_ops *ops,
		pgd_t *pgd, void *private);
int walk_page_range_vma(struct vm_area_struct *vma, unsigned long start,
			unsigned long end, const struct mm_walk_ops *ops,
			void *private);
int walk_page_vma(struct vm_area_struct *vma, const struct mm_walk_ops *ops,
		void *private);
int walk_page_mapping(struct address_space *mapping, pgoff_t first_index,
		      pgoff_t nr, const struct mm_walk_ops *ops,
		      void *private);

typedef int __bitwise folio_walk_flags_t;

/* Walk shared zeropages (small + huge) as well. */
#define FW_ZEROPAGE			((__force folio_walk_flags_t)BIT(0))

enum folio_walk_level {
	FW_LEVEL_PTE,
	FW_LEVEL_PMD,
	FW_LEVEL_PUD,
};

/**
 * struct folio_walk - folio_walk_start() / folio_walk_end() data
 * @page:	exact folio page referenced (if applicable)
 * @level:	page table level identifying the entry type
 * @pte:	pointer to the page table entry (FW_LEVEL_PTE).
 * @pmd:	pointer to the page table entry (FW_LEVEL_PMD).
 * @pud:	pointer to the page table entry (FW_LEVEL_PUD).
 * @ptl:	pointer to the page table lock.
 *
 * (see folio_walk_start() documentation for more details)
 */
struct folio_walk {
	/* public */
	struct page *page;
	enum folio_walk_level level;
	union {
		pte_t *ptep;
		pud_t *pudp;
		pmd_t *pmdp;
	};
	union {
		pte_t pte;
		pud_t pud;
		pmd_t pmd;
	};
	/* private */
	struct vm_area_struct *vma;
	spinlock_t *ptl;
};

struct folio *folio_walk_start(struct folio_walk *fw,
		struct vm_area_struct *vma, unsigned long addr,
		folio_walk_flags_t flags);

#define folio_walk_end(__fw, __vma) do { \
	spin_unlock((__fw)->ptl); \
	if (likely((__fw)->level == FW_LEVEL_PTE)) \
		pte_unmap((__fw)->ptep); \
	vma_pgtable_walk_end(__vma); \
} while (0)

/**
 * enum ptw_step - step control returned by struct ptw_ops
 * @PTW_DESCEND:	descend into the next page table level
 * @PTW_CONTINUE:	advance to the next entry at this level
 * @PTW_AGAIN:		re-evaluate the current entry at @addr
 * @PTW_STOP:		terminate the walk early without error
 * @PTW_NEXT_TABLE:	finish the current table early and proceed to @*_exit
 *
 * Negative return values from callbacks abort the walk and are propagated to
 * the caller of ptw_range(). Positive values other than the enum constants
 * below are disallowable; use @PTW_* for flow control.
 */
enum ptw_step {
	PTW_DESCEND	= 0,
	PTW_CONTINUE	= 1,
	PTW_AGAIN	= 2,
	PTW_STOP	= 3,
	PTW_NEXT_TABLE	= 4,
};

#define PTW_CALLER_RET_BIAS	0x40000000

static __always_inline int ptw_encode_ret(int err)
{
	if (err <= 0)
		return err;
	return err + PTW_CALLER_RET_BIAS;
}

static __always_inline int ptw_decode_ret(int ret)
{
	if (ret > PTW_CALLER_RET_BIAS)
		return ret - PTW_CALLER_RET_BIAS;
	return ret == PTW_STOP ? 0 : ret;
}

/**
 * struct ptw_ops - inline callbacks for ptw_range()
 * @pgd_step:	inspect/handle @pgd covering [@addr, @next)
 * @pgd_post:	optional hook invoked after finishing [@addr, @next) in @pgd
 * @p4d_enter:	optional hook invoked before iterating P4D entries of @pgd;
 *		may set *@p4dp to override p4d_offset(@pgd, @addr) (e.g. fixmap)
 * @p4d_step:	inspect/handle @p4d covering [@addr, @next)
 * @p4d_post:	optional hook invoked after finishing [@addr, @next) in @p4d
 * @p4d_exit:	optional hook paired with @p4d_enter on leaving P4D table
 * @pud_enter:	optional hook invoked before iterating PUD entries of @p4d;
 *		may set *@pudp to override pud_offset(@p4d, @addr) (e.g. fixmap)
 * @pud_step:	inspect/handle @pud covering [@addr, @next)
 * @pud_post:	optional hook invoked after finishing [@addr, @next) in @pud
 * @pud_exit:	optional hook paired with @pud_enter on leaving PUD table
 * @pmd_enter:	optional hook invoked before iterating PMD entries of @pud;
 *		may set *@pmdp to override pmd_offset(@pud, @addr) (e.g. fixmap)
 * @pmd_step:	inspect/handle @pmd covering [@addr, @next)
 * @pmd_post:	optional hook invoked after finishing [@addr, @next) in @pmd
 * @pmd_exit:	optional hook paired with @pmd_enter on leaving PMD table
 * @pte_range:	handle PTE table under @pmd for [@addr, @next). Updating *@addr
 *		to a value < @next with %PTW_AGAIN resumes the PMD entry at the
 *		updated *@addr (e.g. after dropping PTL).
 *
 * Designed to be passed as a static const table to __always_inline walkers so
 * the compiler constant-propagates and devirtualizes all callbacks.
 */
struct ptw_ops {
	int (*pgd_step)(pgd_t *pgd, unsigned long addr, unsigned long next,
			void *ctx);
	void (*pgd_post)(pgd_t *pgd, unsigned long addr, unsigned long next,
			 void *ctx);

	int (*p4d_enter)(pgd_t *pgd, unsigned long addr, unsigned long end,
			 p4d_t **p4dp, void *ctx);
	int (*p4d_step)(p4d_t *p4d, unsigned long addr, unsigned long next,
			void *ctx);
	void (*p4d_post)(p4d_t *p4d, unsigned long addr, unsigned long next,
			 void *ctx);
	void (*p4d_exit)(pgd_t *pgd, unsigned long addr, unsigned long end,
			 void *ctx);

	int (*pud_enter)(p4d_t *p4d, unsigned long addr, unsigned long end,
			 pud_t **pudp, void *ctx);
	int (*pud_step)(pud_t *pud, unsigned long addr, unsigned long next,
			void *ctx);
	void (*pud_post)(pud_t *pud, unsigned long addr, unsigned long next,
			 void *ctx);
	void (*pud_exit)(p4d_t *p4d, unsigned long addr, unsigned long end,
			 void *ctx);

	int (*pmd_enter)(pud_t *pud, unsigned long addr, unsigned long end,
			 pmd_t **pmdp, void *ctx);
	int (*pmd_step)(pmd_t *pmd, unsigned long addr, unsigned long next,
			void *ctx);
	void (*pmd_post)(pmd_t *pmd, unsigned long addr, unsigned long next,
			 void *ctx);
	void (*pmd_exit)(pud_t *pud, unsigned long addr, unsigned long end,
			 void *ctx);

	int (*pte_range)(pmd_t *pmd, unsigned long *addr, unsigned long next,
			 void *ctx);
};

static __always_inline bool ptw_has_pmd_ops(const struct ptw_ops *ops)
{
	return ops->pmd_enter || ops->pmd_step || ops->pte_range ||
	       ops->pmd_post || ops->pmd_exit;
}

static __always_inline bool ptw_has_pud_ops(const struct ptw_ops *ops)
{
	return ops->pud_enter || ops->pud_step || ops->pud_post ||
	       ops->pud_exit || ptw_has_pmd_ops(ops);
}

static __always_inline bool ptw_has_p4d_ops(const struct ptw_ops *ops)
{
	return ops->p4d_enter || ops->p4d_step || ops->p4d_post ||
	       ops->p4d_exit || ptw_has_pud_ops(ops);
}

static __always_inline int
ptw_pmd_range(pud_t *pud, unsigned long addr, unsigned long end,
	      const struct ptw_ops *ops, void *ctx)
{
	unsigned long start = addr, next;
	pmd_t *pmd = NULL;
	int ret = 0;

	if (ops->pmd_enter) {
		ret = ops->pmd_enter(pud, addr, end, &pmd, ctx);
		if (ret == PTW_CONTINUE)
			return 0;
		if (ret)
			return ret;
	}

	if (!pmd)
		pmd = pmd_offset(pud, addr);
	do {
again:
		next = pmd_addr_end(addr, end);
		if (ops->pmd_step) {
			ret = ops->pmd_step(pmd, addr, next, ctx);
			if (ret == PTW_AGAIN)
				goto again;
			if (ret == PTW_CONTINUE)
				goto next_entry;
			if (ret == PTW_NEXT_TABLE)
				goto done_table;
			if (ret)
				goto out;
		}
		if (ops->pte_range) {
			ret = ops->pte_range(pmd, &addr, next, ctx);
			if (ret == PTW_AGAIN)
				goto again;
			if (ret == PTW_CONTINUE)
				goto next_entry;
			if (ret == PTW_NEXT_TABLE)
				goto done_table;
			if (ret)
				goto out;
		}
next_entry:
		if (ops->pmd_post)
			ops->pmd_post(pmd, addr, next, ctx);
	} while (pmd++, addr = next, addr != end);

done_table:
	ret = 0;
out:
	if (ops->pmd_exit)
		ops->pmd_exit(pud, start, end, ctx);
	return ret;
}

static __always_inline int
ptw_pud_range(p4d_t *p4d, unsigned long addr, unsigned long end,
	      const struct ptw_ops *ops, void *ctx)
{
	unsigned long start = addr, next;
	pud_t *pud = NULL;
	int ret = 0;

	if (ops->pud_enter) {
		ret = ops->pud_enter(p4d, addr, end, &pud, ctx);
		if (ret == PTW_CONTINUE)
			return 0;
		if (ret)
			return ret;
	}

	if (!pud)
		pud = pud_offset(p4d, addr);
	do {
again:
		next = pud_addr_end(addr, end);
		if (ops->pud_step) {
			ret = ops->pud_step(pud, addr, next, ctx);
			if (ret == PTW_AGAIN)
				goto again;
			if (ret == PTW_CONTINUE)
				goto next_entry;
			if (ret == PTW_NEXT_TABLE)
				goto done_table;
			if (ret)
				goto out;
		}
		if (ptw_has_pmd_ops(ops)) {
			ret = ptw_pmd_range(pud, addr, next, ops, ctx);
			if (ret == PTW_AGAIN)
				goto again;
			if (ret)
				goto out;
		}
next_entry:
		if (ops->pud_post)
			ops->pud_post(pud, addr, next, ctx);
	} while (pud++, addr = next, addr != end);

done_table:
	ret = 0;
out:
	if (ops->pud_exit)
		ops->pud_exit(p4d, start, end, ctx);
	return ret;
}

static __always_inline int
ptw_p4d_range(pgd_t *pgd, unsigned long addr, unsigned long end,
	      const struct ptw_ops *ops, void *ctx)
{
	unsigned long start = addr, next;
	p4d_t *p4d = NULL;
	int ret = 0;

	if (ops->p4d_enter) {
		ret = ops->p4d_enter(pgd, addr, end, &p4d, ctx);
		if (ret == PTW_CONTINUE)
			return 0;
		if (ret)
			return ret;
	}

	if (!p4d)
		p4d = p4d_offset(pgd, addr);
	do {
again:
		next = p4d_addr_end(addr, end);
		if (ops->p4d_step) {
			ret = ops->p4d_step(p4d, addr, next, ctx);
			if (ret == PTW_AGAIN)
				goto again;
			if (ret == PTW_CONTINUE)
				goto next_entry;
			if (ret == PTW_NEXT_TABLE)
				goto done_table;
			if (ret)
				goto out;
		}
		if (ptw_has_pud_ops(ops)) {
			ret = ptw_pud_range(p4d, addr, next, ops, ctx);
			if (ret == PTW_AGAIN)
				goto again;
			if (ret)
				goto out;
		}
next_entry:
		if (ops->p4d_post)
			ops->p4d_post(p4d, addr, next, ctx);
	} while (p4d++, addr = next, addr != end);

done_table:
	ret = 0;
out:
	if (ops->p4d_exit)
		ops->p4d_exit(pgd, start, end, ctx);
	return ret;
}

static __always_inline int
ptw_pgd_range(pgd_t *pgd, unsigned long addr, unsigned long end,
	      const struct ptw_ops *ops, void *ctx)
{
	unsigned long next;
	int ret;

	do {
again:
		next = pgd_addr_end(addr, end);
		if (ops->pgd_step) {
			ret = ops->pgd_step(pgd, addr, next, ctx);
			if (ret == PTW_AGAIN)
				goto again;
			if (ret == PTW_CONTINUE)
				goto next_entry;
			if (ret == PTW_NEXT_TABLE)
				return 0;
			if (ret)
				return ret;
		}
		if (ptw_has_p4d_ops(ops)) {
			ret = ptw_p4d_range(pgd, addr, next, ops, ctx);
			if (ret == PTW_AGAIN)
				goto again;
			if (ret)
				return ret;
		}
next_entry:
		if (ops->pgd_post)
			ops->pgd_post(pgd, addr, next, ctx);
	} while (pgd++, addr = next, addr != end);

	return 0;
}

static __always_inline int
ptw_range(pgd_t *pgd, unsigned long addr, unsigned long end,
	  const struct ptw_ops *ops, void *ctx)
{
	int ret = ptw_pgd_range(pgd, addr, end, ops, ctx);

	return ptw_decode_ret(ret);
}

#endif /* _LINUX_PAGEWALK_H */
