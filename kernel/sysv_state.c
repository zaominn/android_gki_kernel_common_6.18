// SPDX-License-Identifier: GPL-2.0
#include <linux/slab.h>
#include <linux/sysv_task.h>
#include <linux/xarray.h>

static DEFINE_XARRAY(sysv_states);

struct sysv_task_state *sysv_task_state_get(struct task_struct *tsk, bool alloc)
{
	unsigned long key = (unsigned long)tsk;
	struct sysv_task_state *state = xa_load(&sysv_states, key);
	int error;

	if (state || !alloc)
		return state;

	state = kzalloc(sizeof(*state), GFP_KERNEL_ACCOUNT);
	if (!state)
		return NULL;
	INIT_LIST_HEAD(&state->shm_clist);

	error = xa_insert(&sysv_states, key, state, GFP_KERNEL_ACCOUNT);
	if (!error)
		return state;
	kfree(state);
	if (error == -EBUSY)
		return xa_load(&sysv_states, key);
	return NULL;
}

void sysv_task_state_free(struct task_struct *tsk)
{
	kfree(xa_erase(&sysv_states, (unsigned long)tsk));
}
