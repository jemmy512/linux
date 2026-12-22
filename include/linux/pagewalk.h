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
 * enum pti_level - page table level currently visited by struct pt_iterator
 * @PTI_PGD:	PGD level (@pti->pgd)
 * @PTI_P4D:	P4D level (@pti->p4d)
 * @PTI_PUD:	PUD level (@pti->pud)
 * @PTI_PMD:	PMD level (@pti->pmd)
 * @PTI_NR_LEVELS: number of iterable directory levels above PTE
 */
enum pti_level {
	PTI_PGD = 0,
	PTI_P4D,
	PTI_PUD,
	PTI_PMD,
	PTI_NR_LEVELS,
};

/**
 * enum pti_event - yield point of struct pt_iterator
 * @PTI_DONE:	iteration finished
 * @PTI_ENTER:	about to enter child table at @pti->level covering
 *		[@pti->table_start, @pti->table_end); caller may allocate or
 *		map (e.g. fixmap) and assign @pti->p4d / @pti->pud / @pti->pmd,
 *		or call pti_skip() to skip this table
 * @PTI_STEP:	visiting entry at @pti->level covering [@pti->addr, @pti->next)
 * @PTI_POST:	finished subtree under entry at @pti->level
 * @PTI_EXIT:	leaving table at @pti->level covering
 *		[@pti->table_start, @pti->table_end) (paired with @PTI_ENTER)
 */
enum pti_event {
	PTI_DONE = 0,
	PTI_ENTER,
	PTI_STEP,
	PTI_POST,
	PTI_EXIT,
};

enum pti_action {
	PTI_ACT_DESCEND = 0,
	PTI_ACT_SKIP,
	PTI_ACT_AGAIN,
	PTI_ACT_NEXT_TABLE,
	PTI_ACT_STOP,
};

/* Event subscription mask passed to pti_next() / for_each_pti() */
#define PTI_F_PGD_STEP		BIT(0)
#define PTI_F_PGD_POST		BIT(1)
#define PTI_F_P4D_ENTER		BIT(2)
#define PTI_F_P4D_STEP		BIT(3)
#define PTI_F_P4D_POST		BIT(4)
#define PTI_F_P4D_EXIT		BIT(5)
#define PTI_F_PUD_ENTER		BIT(6)
#define PTI_F_PUD_STEP		BIT(7)
#define PTI_F_PUD_POST		BIT(8)
#define PTI_F_PUD_EXIT		BIT(9)
#define PTI_F_PMD_ENTER		BIT(10)
#define PTI_F_PMD_STEP		BIT(11)
#define PTI_F_PMD_POST		BIT(12)
#define PTI_F_PMD_EXIT		BIT(13)

#define PTI_F_STEPS \
	(PTI_F_PGD_STEP | PTI_F_P4D_STEP | PTI_F_PUD_STEP | PTI_F_PMD_STEP)

#define PTI_F_PMD_MASK \
	(PTI_F_PMD_ENTER | PTI_F_PMD_STEP | PTI_F_PMD_POST | PTI_F_PMD_EXIT)
#define PTI_F_PUD_MASK \
	(PTI_F_PUD_ENTER | PTI_F_PUD_STEP | PTI_F_PUD_POST | PTI_F_PUD_EXIT | \
	 PTI_F_PMD_MASK)
#define PTI_F_P4D_MASK \
	(PTI_F_P4D_ENTER | PTI_F_P4D_STEP | PTI_F_P4D_POST | PTI_F_P4D_EXIT | \
	 PTI_F_PUD_MASK)
#define PTI_F_EXIT_MASK \
	(PTI_F_P4D_EXIT | PTI_F_PUD_EXIT | PTI_F_PMD_EXIT)

/**
 * struct pt_iterator - stateful page table range iterator
 * @addr:		start address of current entry (may be updated < @next
 *			together with pti_again() to resume mid-entry)
 * @next:		end address of current entry
 * @end:		end address of overall walk
 * @table_start:	start address of current table (valid in ENTER / EXIT)
 * @table_end:		end address of current table (valid in ENTER / EXIT)
 * @level:		current page table level (PTI_PGD .. PTI_PMD)
 * @event:		current event (PTI_ENTER / PTI_STEP / PTI_POST / PTI_EXIT)
 * @action:		next transition requested by caller
 * @stopping:		draining active tables for paired PTI_EXIT on pti_stop()
 * @pgd:		current PGD pointer
 * @p4d:		current P4D pointer
 * @pud:		current PUD pointer
 * @pmd:		current PMD pointer
 * @start:		per-level table start stack
 * @bound:		per-level table end stack
 */
struct pt_iterator {
	unsigned long	addr;
	unsigned long	next;
	unsigned long	end;
	unsigned long	table_start;
	unsigned long	table_end;

	enum pti_level	level;
	enum pti_event	event;
	enum pti_action	action;
	bool		stopping;

	pgd_t		*pgd;
	p4d_t		*p4d;
	pud_t		*pud;
	pmd_t		*pmd;

	unsigned long	start[PTI_NR_LEVELS];
	unsigned long	bound[PTI_NR_LEVELS];
};

#define PT_ITERATOR(name, __pgd, __addr, __end)				\
	struct pt_iterator name = {					\
		.addr		= (__addr),				\
		.end		= (__end),				\
		.level		= PTI_PGD,				\
		.event		= PTI_DONE,				\
		.pgd		= (__pgd),				\
		.start		= { [PTI_PGD] = (__addr) },		\
		.bound		= { [PTI_PGD] = (__end) },		\
	}

static __always_inline void pti_init(struct pt_iterator *pti, pgd_t *pgd,
				     unsigned long addr, unsigned long end)
{
	*pti = (struct pt_iterator){
		.addr	= addr,
		.end	= end,
		.level	= PTI_PGD,
		.event	= PTI_DONE,
		.pgd	= pgd,
		.start	= { [PTI_PGD] = addr },
		.bound	= { [PTI_PGD] = end },
	};
}

/**
 * pti_skip - skip descending into the current entry / table and advance
 * @pti: the page table iterator
 */
static __always_inline void pti_skip(struct pt_iterator *pti)
{
	pti->action = PTI_ACT_SKIP;
}

/**
 * pti_again - re-evaluate the current entry at @pti->addr
 * @pti: the page table iterator
 */
static __always_inline void pti_again(struct pt_iterator *pti)
{
	pti->action = PTI_ACT_AGAIN;
}

/**
 * pti_next_table - finish the current table early and proceed to PTI_EXIT
 * @pti: the page table iterator
 */
static __always_inline void pti_next_table(struct pt_iterator *pti)
{
	pti->action = PTI_ACT_NEXT_TABLE;
}

/**
 * pti_stop - terminate the walk early, still running paired PTI_EXIT events
 * @pti: the page table iterator
 *
 * Unlike a raw 'break', pti_stop() drains any active child tables through
 * their PTI_EXIT events (e.g. clearing fixmaps or ending mmu_notifier ranges)
 * before terminating the loop.
 */
static __always_inline void pti_stop(struct pt_iterator *pti)
{
	pti->action = PTI_ACT_STOP;
}

static __always_inline unsigned long
__pti_addr_end(enum pti_level level, unsigned long addr, unsigned long end)
{
	switch (level) {
	case PTI_PGD:
		return pgd_addr_end(addr, end);
	case PTI_P4D:
		return p4d_addr_end(addr, end);
	case PTI_PUD:
		return pud_addr_end(addr, end);
	case PTI_PMD:
		return pmd_addr_end(addr, end);
	default:
		return end;
	}
}

static __always_inline void __pti_advance_ptr(struct pt_iterator *pti)
{
	switch (pti->level) {
	case PTI_PGD:
		pti->pgd++;
		break;
	case PTI_P4D:
		pti->p4d++;
		break;
	case PTI_PUD:
		pti->pud++;
		break;
	case PTI_PMD:
		pti->pmd++;
		break;
	default:
		break;
	}
}

static __always_inline void __pti_reset_child_ptr(struct pt_iterator *pti,
						  enum pti_level child)
{
	switch (child) {
	case PTI_P4D:
		pti->p4d = NULL;
		break;
	case PTI_PUD:
		pti->pud = NULL;
		break;
	case PTI_PMD:
		pti->pmd = NULL;
		break;
	default:
		break;
	}
}

static __always_inline void __pti_resolve_ptr(struct pt_iterator *pti)
{
	switch (pti->level) {
	case PTI_P4D:
		if (!pti->p4d)
			pti->p4d = p4d_offset(pti->pgd, pti->addr);
		break;
	case PTI_PUD:
		if (!pti->pud)
			pti->pud = pud_offset(pti->p4d, pti->addr);
		break;
	case PTI_PMD:
		if (!pti->pmd)
			pti->pmd = pmd_offset(pti->pud, pti->addr);
		break;
	default:
		break;
	}
}

static __always_inline bool __pti_can_descend(enum pti_level level,
					      unsigned int flags)
{
	switch (level) {
	case PTI_PGD:
		return flags & PTI_F_P4D_MASK;
	case PTI_P4D:
		return flags & PTI_F_PUD_MASK;
	case PTI_PUD:
		return flags & PTI_F_PMD_MASK;
	default:
		return false;
	}
}

static __always_inline bool __pti_want_enter(enum pti_level level,
					     unsigned int flags)
{
	switch (level) {
	case PTI_P4D:
		return flags & PTI_F_P4D_ENTER;
	case PTI_PUD:
		return flags & PTI_F_PUD_ENTER;
	case PTI_PMD:
		return flags & PTI_F_PMD_ENTER;
	default:
		return false;
	}
}

static __always_inline bool __pti_want_step(enum pti_level level,
					    unsigned int flags)
{
	switch (level) {
	case PTI_PGD:
		return flags & PTI_F_PGD_STEP;
	case PTI_P4D:
		return flags & PTI_F_P4D_STEP;
	case PTI_PUD:
		return flags & PTI_F_PUD_STEP;
	case PTI_PMD:
		return flags & PTI_F_PMD_STEP;
	default:
		return false;
	}
}

static __always_inline bool __pti_want_post(enum pti_level level,
					    unsigned int flags)
{
	switch (level) {
	case PTI_PGD:
		return flags & PTI_F_PGD_POST;
	case PTI_P4D:
		return flags & PTI_F_P4D_POST;
	case PTI_PUD:
		return flags & PTI_F_PUD_POST;
	case PTI_PMD:
		return flags & PTI_F_PMD_POST;
	default:
		return false;
	}
}

static __always_inline bool __pti_want_exit(enum pti_level level,
					    unsigned int flags)
{
	switch (level) {
	case PTI_P4D:
		return flags & PTI_F_P4D_EXIT;
	case PTI_PUD:
		return flags & PTI_F_PUD_EXIT;
	case PTI_PMD:
		return flags & PTI_F_PMD_EXIT;
	default:
		return false;
	}
}

/**
 * pti_next - advance page table iterator to the next subscribed event
 * @pti:	the page table iterator
 * @flags:	bitmask of PTI_F_* events to yield (normally a constant)
 *
 * Return: the next &enum pti_event, or %PTI_DONE when complete.
 */
static __always_inline enum pti_event
pti_next(struct pt_iterator *pti, unsigned int flags)
{
	enum pti_action act = pti->action;

	pti->action = PTI_ACT_DESCEND;

	if (unlikely(pti->event == PTI_DONE)) {
		if (pti->addr >= pti->end)
			return PTI_DONE;
		goto step_entry;
	}

	if (unlikely(act == PTI_ACT_STOP)) {
		if (!(flags & PTI_F_EXIT_MASK)) {
			pti->event = PTI_DONE;
			return PTI_DONE;
		}
		pti->stopping = true;
		if (pti->event == PTI_ENTER)
			goto pop_level;
		goto exit_table;
	}

	if (unlikely(pti->stopping))
		goto pop_level;

	switch (pti->event) {
	case PTI_ENTER:
		if (act == PTI_ACT_AGAIN) {
			/* Retry parent entry (e.g. raced PUD split) */
			pti->level--;
			pti->addr = pti->table_start;
			goto step_entry;
		}
		if (act == PTI_ACT_SKIP) {
			pti->level--;
			pti->next = pti->table_end;
			goto post_entry;
		}
		if (act == PTI_ACT_NEXT_TABLE)
			goto exit_table;
		__pti_resolve_ptr(pti);
		goto step_entry;

	case PTI_STEP:
		if (act == PTI_ACT_AGAIN)
			goto step_entry;
		if (act == PTI_ACT_NEXT_TABLE)
			goto exit_table;
		if (act == PTI_ACT_DESCEND &&
		    __pti_can_descend(pti->level, flags))
			goto descend_level;
		goto post_entry;

	case PTI_POST:
		goto advance_entry;

	case PTI_EXIT:
		goto pop_level;

	default:
		return PTI_DONE;
	}

descend_level:
	pti->level++;
	pti->start[pti->level] = pti->addr;
	pti->bound[pti->level] = pti->next;
	__pti_reset_child_ptr(pti, pti->level);
	if (__pti_want_enter(pti->level, flags)) {
		pti->table_start = pti->addr;
		pti->table_end = pti->next;
		pti->event = PTI_ENTER;
		return PTI_ENTER;
	}
	__pti_resolve_ptr(pti);

step_entry:
	pti->next = __pti_addr_end(pti->level, pti->addr,
				   pti->bound[pti->level]);
	if (__pti_want_step(pti->level, flags)) {
		pti->event = PTI_STEP;
		return PTI_STEP;
	}
	if (__pti_can_descend(pti->level, flags))
		goto descend_level;

post_entry:
	if (__pti_want_post(pti->level, flags)) {
		pti->event = PTI_POST;
		return PTI_POST;
	}

advance_entry:
	__pti_advance_ptr(pti);
	pti->addr = pti->next;
	if (pti->addr != pti->bound[pti->level])
		goto step_entry;

exit_table:
	if (pti->level > PTI_PGD && __pti_want_exit(pti->level, flags)) {
		pti->table_start = pti->start[pti->level];
		pti->table_end = pti->bound[pti->level];
		pti->event = PTI_EXIT;
		return PTI_EXIT;
	}

pop_level:
	if (pti->level == PTI_PGD) {
		pti->event = PTI_DONE;
		return PTI_DONE;
	}
	pti->next = pti->bound[pti->level];
	pti->level--;
	if (unlikely(pti->stopping))
		goto exit_table;
	goto post_entry;
}

#define for_each_pti(pti, flags)					\
	for (; pti_next((pti), (flags)) != PTI_DONE; )

#endif /* _LINUX_PAGEWALK_H */
