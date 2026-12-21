// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2000 - 2007 Jeff Dike (jdike@{addtoit,linux.intel}.com)
 */

#include <linux/mm.h>
#include <linux/module.h>
#include <linux/pagewalk.h>
#include <linux/sched/signal.h>

#include <asm/tlbflush.h>
#include <asm/mmu_context.h>
#include <as-layout.h>
#include <mem_user.h>
#include <os.h>
#include <skas.h>
#include <kern_util.h>

struct vm_ops {
	struct mm_id *mm_idp;

	int (*mmap)(struct mm_id *mm_idp,
		    unsigned long virt, unsigned long len, int prot,
		    int phys_fd, unsigned long long offset);
	int (*unmap)(struct mm_id *mm_idp,
		     unsigned long virt, unsigned long len);
};

static int kern_map(struct mm_id *mm_idp,
		    unsigned long virt, unsigned long len, int prot,
		    int phys_fd, unsigned long long offset)
{
	return os_map_memory((void *)virt, phys_fd, offset, len,
			     prot & UM_PROT_READ, prot & UM_PROT_WRITE,
			     prot & UM_PROT_EXEC);
}

static int kern_unmap(struct mm_id *mm_idp,
		      unsigned long virt, unsigned long len)
{
	return os_unmap_memory((void *)virt, len);
}

static inline int update_pte_range(pmd_t *pmd, unsigned long addr,
				   unsigned long end,
				   struct vm_ops *ops)
{
	pte_t *pte;
	int ret = 0;

	pte = pte_offset_kernel(pmd, addr);
	do {
		if (!pte_needsync(*pte))
			continue;

		if (pte_present(*pte)) {
			__u64 offset;
			unsigned long phys = pte_val(*pte) & PAGE_MASK;
			int fd = phys_mapping(phys, &offset);
			int r, w, x, prot;

			r = pte_read(*pte);
			w = pte_write(*pte);
			x = pte_exec(*pte);
			if (!pte_young(*pte)) {
				r = 0;
				w = 0;
			} else if (!pte_dirty(*pte))
				w = 0;

			prot = (r ? UM_PROT_READ : 0) |
			       (w ? UM_PROT_WRITE : 0) |
			       (x ? UM_PROT_EXEC : 0);

			ret = ops->mmap(ops->mm_idp, addr, PAGE_SIZE,
					prot, fd, offset);
		} else
			ret = ops->unmap(ops->mm_idp, addr, PAGE_SIZE);

		*pte = pte_mkuptodate(*pte);
	} while (pte++, addr += PAGE_SIZE, ((addr < end) && !ret));
	return ret;
}

static int um_tlb_ptw_pgd_step(pgd_t *pgd, unsigned long addr,
			       unsigned long next, void *data)
{
	struct vm_ops *ops = data;
	int ret;

	if (!pgd_present(*pgd)) {
		if (pgd_needsync(*pgd)) {
			ret = ops->unmap(ops->mm_idp, addr, next - addr);
			pgd_mkuptodate(*pgd);
			if (ret)
				return ptw_encode_ret(ret);
		}
		return PTW_CONTINUE;
	}
	return PTW_DESCEND;
}

static int um_tlb_ptw_p4d_step(p4d_t *p4d, unsigned long addr,
			       unsigned long next, void *data)
{
	struct vm_ops *ops = data;
	int ret;

	if (!p4d_present(*p4d)) {
		if (p4d_needsync(*p4d)) {
			ret = ops->unmap(ops->mm_idp, addr, next - addr);
			p4d_mkuptodate(*p4d);
			if (ret)
				return ptw_encode_ret(ret);
		}
		return PTW_CONTINUE;
	}
	return PTW_DESCEND;
}

static int um_tlb_ptw_pud_step(pud_t *pud, unsigned long addr,
			       unsigned long next, void *data)
{
	struct vm_ops *ops = data;
	int ret;

	if (!pud_present(*pud)) {
		if (pud_needsync(*pud)) {
			ret = ops->unmap(ops->mm_idp, addr, next - addr);
			pud_mkuptodate(*pud);
			if (ret)
				return ptw_encode_ret(ret);
		}
		return PTW_CONTINUE;
	}
	return PTW_DESCEND;
}

static int um_tlb_ptw_pmd_step(pmd_t *pmd, unsigned long addr,
			       unsigned long next, void *data)
{
	struct vm_ops *ops = data;
	int ret;

	if (!pmd_present(*pmd)) {
		if (pmd_needsync(*pmd)) {
			ret = ops->unmap(ops->mm_idp, addr, next - addr);
			pmd_mkuptodate(*pmd);
			if (ret)
				return ptw_encode_ret(ret);
		}
		return PTW_CONTINUE;
	}
	ret = update_pte_range(pmd, addr, next, ops);
	return ptw_encode_ret(ret);
}

static const struct ptw_ops um_tlb_ptw_ops = {
	.pgd_step	= um_tlb_ptw_pgd_step,
	.p4d_step	= um_tlb_ptw_p4d_step,
	.pud_step	= um_tlb_ptw_pud_step,
	.pmd_step	= um_tlb_ptw_pmd_step,
};

int um_tlb_sync(struct mm_struct *mm)
{
	struct vm_ops ops;
	unsigned long addr, end;
	int ret = 0;

	guard(spinlock_irqsave)(&mm->page_table_lock);
	guard(spinlock_irqsave)(&mm->context.sync_tlb_lock);

	end = mm->context.sync_tlb_range_to;
	if (end == 0)
		return 0;

	ops.mm_idp = &mm->context.id;
	if (mm == &init_mm) {
		ops.mmap = kern_map;
		ops.unmap = kern_unmap;
	} else {
		ops.mmap = map;
		ops.unmap = unmap;
	}

	addr = mm->context.sync_tlb_range_from;
	if (addr < end)
		ret = ptw_range(pgd_offset(mm, addr), addr, end,
				&um_tlb_ptw_ops, &ops);

	if (ret == -ENOMEM)
		report_enomem();

	mm->context.sync_tlb_range_from = 0;
	mm->context.sync_tlb_range_to = 0;

	return ret;
}

void flush_tlb_all(void)
{
	/*
	 * Don't bother flushing if this address space is about to be
	 * destroyed.
	 */
	if (atomic_read(&current->mm->mm_users) == 0)
		return;

	flush_tlb_mm(current->mm);
}

void flush_tlb_mm(struct mm_struct *mm)
{
	struct vm_area_struct *vma;
	VMA_ITERATOR(vmi, mm, 0);

	for_each_vma(vmi, vma)
		um_tlb_mark_sync(mm, vma->vm_start, vma->vm_end);
}
