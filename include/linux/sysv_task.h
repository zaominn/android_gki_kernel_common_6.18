/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_SYSV_TASK_H
#define _LINUX_SYSV_TASK_H

#include <linux/compiler.h>
#include <linux/list.h>

struct task_struct;
struct sem_undo_list;

struct sysv_task_state {
	struct sem_undo_list *undo_list;
	struct list_head shm_clist;
};

#ifdef CONFIG_SYSVIPC
struct sysv_task_state *sysv_task_state_get(struct task_struct *tsk, bool alloc);
void sysv_task_state_free(struct task_struct *tsk);

static inline struct sem_undo_list *sysv_task_undo(struct task_struct *tsk)
{
	struct sysv_task_state *state = sysv_task_state_get(tsk, false);

	return state ? READ_ONCE(state->undo_list) : NULL;
}
#else
static inline void sysv_task_state_free(struct task_struct *tsk)
{
}
#endif

#endif
