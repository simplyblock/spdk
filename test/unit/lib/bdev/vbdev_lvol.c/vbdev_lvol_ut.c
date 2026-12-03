/*   SPDX-License-Identifier: BSD-3-Clause
 *   Copyright (C) 2017 Intel Corporation.
 *   All rights reserved.
 *   Copyright (c) 2022-2023 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 */

#include "spdk_internal/cunit.h"
#include "spdk/string.h"

#include "common/lib/ut_multithread.c"
/* main allocates 5 threads, ids 1..5: UT threads 0, 1, 2 have a sync replication
 * slot, UT threads 3 and 4 are beyond the limit. */
#define LVOL_SYNC_MAX_THREADS 4
#include "bdev/lvol/vbdev_lvol.c"

#define SPDK_BS_PAGE_SIZE 0x1000

int g_lvolerrno;
int g_lvserrno;
int g_cluster_size;
int g_num_clusters = 0;
int g_registered_bdevs;
int g_num_lvols = 0;
int g_lvol_open_enomem = -1;
struct spdk_lvol_store *g_lvs = NULL;
struct spdk_lvol *g_lvol = NULL;
struct lvol_store_bdev *g_lvs_bdev = NULL;
struct spdk_bdev_io *g_io = NULL;
struct spdk_io_channel *g_ch = NULL;

#define DEFAULT_BDEV_NAME "bdev"
#define DEFAULT_BDEV_UUID "a27fd8fe-d4b9-431e-a044-271016228ce4"
static struct spdk_bdev g_bdev = {};
static struct spdk_lvol_store *g_lvol_store = NULL;
bool lvol_store_initialize_fail = false;
bool lvol_store_initialize_cb_fail = false;
bool lvol_already_opened = false;
bool g_examine_done = false;
bool g_bdev_alias_already_exists = false;
bool g_lvs_with_name_already_exists = false;
bool g_ext_api_called;
bool g_bdev_is_missing = false;

DEFINE_STUB_V(spdk_bdev_module_fini_start_done, (void));
DEFINE_STUB_V(spdk_bdev_update_bs_blockcnt, (struct spdk_bs_dev *bs_dev));
DEFINE_STUB_V(spdk_blob_set_io_priority_class, (struct spdk_blob *blob, int priority_class));
DEFINE_STUB_V(spdk_lvs_set_leader_by_uuid, (struct spdk_lvol_store *lvs, bool leader));
DEFINE_STUB_V(spdk_lvol_set_leader_by_uuid, (const struct spdk_uuid *uuid, bool leader));
DEFINE_STUB_V(spdk_lvs_update_on_failover, (struct spdk_lvol_store *lvs));
DEFINE_STUB_V(spdk_lvol_update_on_failover, (struct spdk_lvol_store *lvs, struct spdk_lvol *lvol, bool send_md_thread));
DEFINE_STUB_V(spdk_lvs_grow_live, (struct spdk_lvol_store *lvs,
				   spdk_lvs_op_complete cb_fn, void *cb_arg));
DEFINE_STUB_V(spdk_change_redirect_state, (struct spdk_lvol_store *lvs, bool disconnect));
DEFINE_STUB_V(spdk_lvs_check_active_process, (struct spdk_lvol_store *lvs, struct spdk_lvol *lvol, uint8_t type));
DEFINE_STUB(spdk_lvs_ha_takeover_blocked, bool, (struct spdk_lvol_store *lvs), false);
DEFINE_STUB_V(spdk_sub_stat_ext, (struct spdk_io_channel *ch));
DEFINE_STUB_V(spdk_lvs_store_hublvol_channel, (struct spdk_lvol_store *lvs, struct spdk_io_channel *ch));
DEFINE_STUB_V(spdk_lvol_rediret_io_change_state, (struct spdk_lvol *lvol));
DEFINE_STUB_V(spdk_lvol_chain, (struct spdk_lvol *origlvol, struct spdk_lvol *clone, spdk_lvol_op_complete cb_fn, void *cb_arg));
DEFINE_STUB(spdk_tdev_get_hub_channel, struct spdk_io_channel *, (struct spdk_transfer_dev *tdev, struct spdk_thread *thread), NULL);
DEFINE_STUB_V(spdk_lvs_rmt_bdev_remove, (struct spdk_transfer_dev *tdev));
DEFINE_STUB(spdk_unload_lvs_poll_group, bool, (struct spdk_lvol_store *lvs), false);
/* Counted: lvol_op_comp calls it to freeze the lvstore, block its ports and drop
 * leadership; tests assert when it must (not) be called. */
static int g_lvs_queued_failed_io_calls;
int
spdk_lvs_queued_failed_IO(struct spdk_lvol_store *lvs)
{
	g_lvs_queued_failed_io_calls++;
	return 0;
}
DEFINE_STUB(spdk_lvol_freeze_io, enum freeze_io_result, (struct spdk_lvol *lvol, struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io, spdk_lvol_op_migrate_complete cb_fn), FREEZE_IO_QUEUED);
DEFINE_STUB_V(spdk_add_stat_ext, (struct spdk_io_channel *ch));
DEFINE_STUB(spdk_bdev_get_memory_domains, int, (struct spdk_bdev *bdev,
		struct spdk_memory_domain **domains, int array_size), 0);
DEFINE_STUB(spdk_blob_get_esnap_id, int,
	    (struct spdk_blob *blob, const void **id, size_t *len), -ENOTSUP);
DEFINE_STUB(spdk_blob_is_esnap_clone, bool, (const struct spdk_blob *blob), false);
DEFINE_STUB(spdk_blob_locked_operation_in_progress, bool, (const struct spdk_blob *blob), false);
DEFINE_STUB(spdk_lvs_queued_rsp, bool, (struct spdk_lvol_store *lvs, struct spdk_bdev_io *bdev_io), false);
DEFINE_STUB(spdk_lvol_iter_immediate_clones, int,
	    (struct spdk_lvol *lvol, spdk_lvol_iter_cb cb_fn, void *cb_arg), -ENOTSUP);
DEFINE_STUB(spdk_lvs_esnap_missing_add, int,
	    (struct spdk_lvol_store *lvs, struct spdk_lvol *lvol, const void *esnap_id,
	     uint32_t id_len), -ENOTSUP);
DEFINE_STUB(spdk_blob_get_esnap_bs_dev, struct spdk_bs_dev *, (const struct spdk_blob *blob), NULL);
DEFINE_STUB(spdk_lvol_is_degraded, bool, (const struct spdk_lvol *lvol), false);
DEFINE_STUB(spdk_bs_get_hub_channel, struct spdk_io_channel	*, (struct spdk_io_channel *ch), NULL);
DEFINE_STUB(spdk_bs_set_hub_channel, bool, (struct spdk_io_channel *ch, struct spdk_io_channel *hub_ch, void *desc), true);
DEFINE_STUB(spdk_blob_get_num_allocated_clusters, uint64_t, (struct spdk_blob *blob), 0);
DEFINE_STUB(spdk_blob_get_id, uint64_t, (struct spdk_blob *blob), 0);
DEFINE_STUB(spdk_blob_get_map_id, uint16_t, (struct spdk_blob *blob), 0);
DEFINE_STUB(spdk_blob_get_geometry, uint8_t, (struct spdk_blob *blob), 0);
DEFINE_STUB(spdk_blob_get_open_ref, uint32_t, (struct spdk_blob *blob), 0);
DEFINE_STUB(spdk_lvol_copy_blob, int, (struct spdk_lvol *lvol), 0);
DEFINE_STUB(spdk_bs_get_md_thread, struct spdk_thread *, (struct spdk_blob_store *bs), NULL);
DEFINE_STUB_V(spdk_bdev_free_io, (struct spdk_bdev_io *g_bdev_io));

/* Counted and recorded; completes inline with 0, so a transfer command that
 * reaches it completes its host IO and frees its context. */
static struct {
	int			calls;
	struct spdk_blob	*blob;
	uint32_t		count;
	uint32_t		first;
} g_ut_alloc;

void
spdk_blob_alloc_clusters(struct spdk_blob *blob, const uint32_t *clusters, uint32_t count,
			 spdk_blob_op_complete cb_fn, void *cb_arg)
{
	g_ut_alloc.calls++;
	g_ut_alloc.blob = blob;
	g_ut_alloc.count = count;
	g_ut_alloc.first = count > 0 ? clusters[0] : UINT32_MAX;
	cb_fn(cb_arg, 0);
}

/*
 * Control the remote write, write-zeroes and unmap fakes for hub and mirror IO.
 * A nonzero g_ut_rio_rc rejects submission. Successful submissions save the
 * callback by default so the test can choose when to complete it. Set
 * g_ut_rio_inline for inline completion with g_ut_rio_inline_success.
 */
static struct {
	int			writev_calls;
	int			wz_calls;
	int			unmap_calls;
	int			readv_calls;
	struct spdk_bdev_desc	*desc;
	struct spdk_io_channel	*ch;
	struct iovec		*iov;		/* of the last write */
	int			iovcnt;
	uint64_t		offset;
	uint64_t		num_blocks;
	spdk_bdev_io_completion_cb cb;
	void			*cb_arg;
} g_ut_rio;
static int g_ut_rio_rc;
static bool g_ut_rio_inline;
static bool g_ut_rio_inline_success;
/* what a kept callback gets as its bdev_io; spdk_bdev_free_io is a stub */
static struct spdk_bdev_io g_ut_rio_bdev_io;

static int
ut_rio_submit(int *calls, struct spdk_bdev_desc *desc, struct spdk_io_channel *ch,
	      uint64_t offset_blocks, uint64_t num_blocks, spdk_bdev_io_completion_cb cb,
	      void *cb_arg)
{
	(*calls)++;
	g_ut_rio.desc = desc;
	g_ut_rio.ch = ch;
	g_ut_rio.offset = offset_blocks;
	g_ut_rio.num_blocks = num_blocks;
	if (g_ut_rio_rc != 0) {
		return g_ut_rio_rc;
	}
	if (g_ut_rio_inline) {
		cb(&g_ut_rio_bdev_io, g_ut_rio_inline_success, cb_arg);
		return 0;
	}
	g_ut_rio.cb = cb;
	g_ut_rio.cb_arg = cb_arg;
	return 0;
}

/* Complete the kept remote IO; the callback may submit the next one. */
static void
ut_rio_complete(bool success)
{
	spdk_bdev_io_completion_cb cb = g_ut_rio.cb;
	void *cb_arg = g_ut_rio.cb_arg;

	SPDK_CU_ASSERT_FATAL(cb != NULL);
	g_ut_rio.cb = NULL;
	g_ut_rio.cb_arg = NULL;
	cb(&g_ut_rio_bdev_io, success, cb_arg);
}

int
spdk_bdev_writev_blocks_ext(struct spdk_bdev_desc *desc, struct spdk_io_channel *ch,
			    struct iovec *iov, int iovcnt, uint64_t offset_blocks, uint64_t num_blocks,
			    spdk_bdev_io_completion_cb cb, void *cb_arg,
			    struct spdk_bdev_ext_io_opts *opts)
{
	g_ut_rio.iov = iov;
	g_ut_rio.iovcnt = iovcnt;
	return ut_rio_submit(&g_ut_rio.writev_calls, desc, ch, offset_blocks, num_blocks, cb, cb_arg);
}

int
spdk_bdev_write_zeroes_blocks(struct spdk_bdev_desc *desc, struct spdk_io_channel *ch,
			      uint64_t offset_blocks, uint64_t num_blocks,
			      spdk_bdev_io_completion_cb cb, void *cb_arg)
{
	return ut_rio_submit(&g_ut_rio.wz_calls, desc, ch, offset_blocks, num_blocks, cb, cb_arg);
}

int
spdk_bdev_unmap_blocks(struct spdk_bdev_desc *desc, struct spdk_io_channel *ch,
		       uint64_t offset_blocks, uint64_t num_blocks,
		       spdk_bdev_io_completion_cb cb, void *cb_arg)
{
	return ut_rio_submit(&g_ut_rio.unmap_calls, desc, ch, offset_blocks, num_blocks, cb, cb_arg);
}

/* Count unexpected remote reads without completing them. */
int
spdk_bdev_readv_blocks_ext(struct spdk_bdev_desc *desc, struct spdk_io_channel *ch,
			   struct iovec *iov, int iovcnt, uint64_t offset_blocks, uint64_t num_blocks,
			   spdk_bdev_io_completion_cb cb, void *cb_arg,
			   struct spdk_bdev_ext_io_opts *opts)
{
	g_ut_rio.readv_calls++;
	return 0;
}
DEFINE_STUB(spdk_lvol_get_xfer_whole_cluster_pct, uint32_t, (void), 100);
struct spdk_blob {
	uint64_t	id;
	char		name[32];
};

struct spdk_blob_store {
	spdk_bs_esnap_dev_create esnap_bs_dev_create;
};

const struct spdk_bdev_aliases_list *
spdk_bdev_get_aliases(const struct spdk_bdev *bdev)
{
	return &bdev->aliases;
}

bool
spdk_lvs_nonleader_timeout(struct spdk_lvol_store *lvs)
{
	return false;
}

uint32_t
spdk_bdev_get_md_size(const struct spdk_bdev *bdev)
{
	return bdev->md_len;
}

const struct spdk_uuid *
spdk_bdev_get_uuid(const struct spdk_bdev *bdev)
{
	return &bdev->uuid;
}

struct spdk_io_channel *
spdk_bdev_io_get_io_channel(struct spdk_bdev_io *bdev_io)
{
	struct spdk_lvol *lvol = bdev_io->bdev->ctxt;
	CU_ASSERT(lvol == g_lvol);
	return g_ch;	
}

/* The hub desc of the reservation tests hands out real channels on an io_device,
 * so a channel that is never released shows up as a device that cannot be
 * unregistered, which is what keeps bdev_nvme from deleting a hub path. */
#define UT_HUB_DESC ((struct spdk_bdev_desc *)0x2)
static int g_ut_hub_devs[32];
static int *g_ut_hub_dev = &g_ut_hub_devs[0];
static int g_ut_hub_ndev;
static bool g_ut_hub_registered;
static int g_ut_hub_channels;

static int
ut_hub_ch_create(void *io_device, void *ctx_buf)
{
	g_ut_hub_channels++;
	return 0;
}

/* new_md_journal: vbdev_lvs_unload / vbdev_lvs_destruct remove the lvstore from a 100 ms poller,
 * once its transfer devices are gone (vbdev_lvs_destroy_tdevs_poller). */
static void
ut_vbdev_lvs_settle(void)
{
	spdk_delay_us(100 * 1000);
	poll_threads();
}

static void
ut_hub_ch_destroy(void *io_device, void *ctx_buf)
{
	g_ut_hub_channels--;
}

struct spdk_bdev_desc {
	struct spdk_bdev	*bdev;
	bool			write;
	spdk_bdev_event_cb_t	event_cb;
	void			*event_ctx;
};

/* Descriptors the fake spdk_bdev_open_ext handed out and that are not closed yet.
 * Tests also use made-up descriptor pointers (UT_HUB_DESC, ...): only a
 * descriptor found here may be dereferenced. */
#define UT_MAX_DESCS 16
static struct spdk_bdev_desc *g_ut_descs[UT_MAX_DESCS];
static int g_ut_bdev_opens;
static int g_ut_bdev_closes;
static struct spdk_thread *g_ut_bdev_close_thread;

static bool
ut_desc_is_open(struct spdk_bdev_desc *desc)
{
	int i;

	for (i = 0; i < UT_MAX_DESCS; i++) {
		if (desc != NULL && g_ut_descs[i] == desc) {
			return true;
		}
	}
	return false;
}

/* Remote bdevs a test registers (sync replication): spdk_bdev_get_by_name finds
 * them, each is an io_device whose channels are real and counted. */
#define UT_MAX_REMOTE_BDEVS 8
static struct spdk_bdev *g_ut_remote_bdevs[UT_MAX_REMOTE_BDEVS];
static int g_ut_remote_channels;
static int g_ut_remote_get_ch_calls;
static bool g_ut_remote_ch_null;

static int
ut_remote_ch_create(void *io_device, void *ctx_buf)
{
	g_ut_remote_channels++;
	return 0;
}

static void
ut_remote_ch_destroy(void *io_device, void *ctx_buf)
{
	g_ut_remote_channels--;
}

static bool
ut_remote_bdev_known(struct spdk_bdev *bdev)
{
	int i;

	for (i = 0; i < UT_MAX_REMOTE_BDEVS; i++) {
		if (g_ut_remote_bdevs[i] == bdev) {
			return true;
		}
	}
	return false;
}

static void
ut_remote_bdev_add(struct spdk_bdev *bdev)
{
	int i;

	for (i = 0; i < UT_MAX_REMOTE_BDEVS; i++) {
		if (g_ut_remote_bdevs[i] == NULL) {
			g_ut_remote_bdevs[i] = bdev;
			spdk_io_device_register(bdev, ut_remote_ch_create, ut_remote_ch_destroy, 0,
						bdev->name);
			return;
		}
	}
	SPDK_CU_ASSERT_FATAL(false);
}

static void
ut_remote_bdevs_clear(void)
{
	int i;

	for (i = 0; i < UT_MAX_REMOTE_BDEVS; i++) {
		if (g_ut_remote_bdevs[i] != NULL) {
			spdk_io_device_unregister(g_ut_remote_bdevs[i], NULL);
			g_ut_remote_bdevs[i] = NULL;
		}
	}
	poll_threads();
	g_ut_remote_ch_null = false;
}

/* What the bdev layer does on hot-remove: the event callback of every open
 * descriptor of the bdev is called with REMOVE. */
static void
ut_remote_bdev_fire_remove(struct spdk_bdev *bdev)
{
	int i;

	for (i = 0; i < UT_MAX_DESCS; i++) {
		if (g_ut_descs[i] != NULL && g_ut_descs[i]->bdev == bdev &&
		    g_ut_descs[i]->event_cb != NULL) {
			g_ut_descs[i]->event_cb(SPDK_BDEV_EVENT_REMOVE, bdev,
						g_ut_descs[i]->event_ctx);
		}
	}
}

struct spdk_io_channel *
spdk_bdev_get_io_channel(struct spdk_bdev_desc *desc)
{
	if (desc == UT_HUB_DESC) {
		return g_ut_hub_registered ? spdk_get_io_channel(g_ut_hub_dev) : NULL;
	}
	if (ut_desc_is_open(desc) && ut_remote_bdev_known(desc->bdev)) {
		g_ut_remote_get_ch_calls++;
		return g_ut_remote_ch_null ? NULL : spdk_get_io_channel(desc->bdev);
	}
	if (desc != NULL) {
		return (struct spdk_io_channel *)0x1;
	}
	return NULL;
}

int
spdk_bdev_alias_add(struct spdk_bdev *bdev, const char *alias)
{
	struct spdk_bdev_alias *tmp;

	CU_ASSERT(alias != NULL);
	CU_ASSERT(bdev != NULL);
	if (g_bdev_alias_already_exists) {
		return -EEXIST;
	}

	tmp = calloc(1, sizeof(*tmp));
	SPDK_CU_ASSERT_FATAL(tmp != NULL);

	tmp->alias.name = strdup(alias);
	SPDK_CU_ASSERT_FATAL(tmp->alias.name != NULL);

	TAILQ_INSERT_TAIL(&bdev->aliases, tmp, tailq);

	return 0;
}

int
spdk_bdev_alias_del(struct spdk_bdev *bdev, const char *alias)
{
	struct spdk_bdev_alias *tmp;

	CU_ASSERT(bdev != NULL);

	TAILQ_FOREACH(tmp, &bdev->aliases, tailq) {
		SPDK_CU_ASSERT_FATAL(alias != NULL);
		if (strncmp(alias, tmp->alias.name, SPDK_LVOL_NAME_MAX) == 0) {
			TAILQ_REMOVE(&bdev->aliases, tmp, tailq);
			free(tmp->alias.name);
			free(tmp);
			return 0;
		}
	}

	return -ENOENT;
}

void
spdk_bdev_alias_del_all(struct spdk_bdev *bdev)
{
	struct spdk_bdev_alias *p, *tmp;

	TAILQ_FOREACH_SAFE(p, &bdev->aliases, tailq, tmp) {
		TAILQ_REMOVE(&bdev->aliases, p, tailq);
		free(p->alias.name);
		free(p);
	}
}

void
spdk_bdev_destruct_done(struct spdk_bdev *bdev, int bdeverrno)
{
	CU_ASSERT(bdeverrno == 0);
	SPDK_CU_ASSERT_FATAL(bdev->internal.unregister_cb != NULL);
	bdev->internal.unregister_cb(bdev->internal.unregister_ctx, bdeverrno);
}

struct ut_bs_dev {
	struct spdk_bs_dev bs_dev;
	struct spdk_bdev *bdev;
};

static void
ut_bs_dev_destroy(struct spdk_bs_dev *bs_dev)
{
	struct ut_bs_dev *ut_bs_dev = SPDK_CONTAINEROF(bs_dev, struct ut_bs_dev, bs_dev);

	free(ut_bs_dev);
}

static struct spdk_bdev *
ut_bs_dev_get_base_bdev(struct spdk_bs_dev *bs_dev)
{
	struct ut_bs_dev *ut_bs_dev = SPDK_CONTAINEROF(bs_dev, struct ut_bs_dev, bs_dev);
	return ut_bs_dev->bdev;
}

int
spdk_bdev_create_bs_dev(const char *bdev_name, bool write,
			struct spdk_bdev_bs_dev_opts *opts, size_t opts_size,
			spdk_bdev_event_cb_t event_cb, void *event_ctx,
			struct spdk_bs_dev **bs_dev)
{
	struct spdk_bdev *bdev;
	struct ut_bs_dev *ut_bs_dev;

	bdev = spdk_bdev_get_by_name(bdev_name);
	if (bdev == NULL) {
		return -ENODEV;
	}

	if (lvol_already_opened) {
		return -EINVAL;
	}

	ut_bs_dev = calloc(1, sizeof(*ut_bs_dev));
	SPDK_CU_ASSERT_FATAL(ut_bs_dev != NULL);

	ut_bs_dev->bs_dev.blocklen = 4096;
	SPDK_CU_ASSERT_FATAL(SPDK_BS_PAGE_SIZE % ut_bs_dev->bs_dev.blocklen == 0);
	ut_bs_dev->bs_dev.blockcnt = 128;
	ut_bs_dev->bdev = bdev;
	ut_bs_dev->bs_dev.destroy = ut_bs_dev_destroy;
	ut_bs_dev->bs_dev.get_base_bdev = ut_bs_dev_get_base_bdev;
	*bs_dev = &ut_bs_dev->bs_dev;

	g_cluster_size = SPDK_LVS_OPTS_CLUSTER_SZ;
	SPDK_CU_ASSERT_FATAL(g_cluster_size % SPDK_BS_PAGE_SIZE == 0);
	g_num_clusters = spdk_divide_round_up(ut_bs_dev->bs_dev.blockcnt, g_cluster_size);

	return 0;
}

void
spdk_lvs_grow(struct spdk_bs_dev *bs_dev, spdk_lvs_op_with_handle_complete cb_fn, void *cb_arg)
{
	cb_fn(cb_arg, NULL, -EINVAL);
}

void
spdk_lvs_rename(struct spdk_lvol_store *lvs, const char *new_name,
		spdk_lvs_op_complete cb_fn, void *cb_arg)
{
	if (g_lvs_with_name_already_exists) {
		g_lvolerrno = -EEXIST;
	} else {
		snprintf(lvs->name, sizeof(lvs->name), "%s", new_name);
		g_lvolerrno = 0;
	}

	cb_fn(cb_arg, g_lvolerrno);
}

void
spdk_lvol_rename(struct spdk_lvol *lvol, const char *new_name,
		 spdk_lvol_op_complete cb_fn, void *cb_arg)
{
	struct spdk_lvol *tmp;

	if (strncmp(lvol->name, new_name, SPDK_LVOL_NAME_MAX) == 0) {
		cb_fn(cb_arg, 0);
		return;
	}

	TAILQ_FOREACH(tmp, &lvol->lvol_store->lvols, link) {
		if (strncmp(tmp->name, new_name, SPDK_LVOL_NAME_MAX) == 0) {
			SPDK_ERRLOG("Lvol %s already exists in lvol store %s\n", new_name, lvol->lvol_store->name);
			cb_fn(cb_arg, -EEXIST);
			return;
		}
	}

	snprintf(lvol->name, sizeof(lvol->name), "%s", new_name);

	cb_fn(cb_arg, g_lvolerrno);
}

void
spdk_lvol_open(struct spdk_lvol *lvol, spdk_lvol_op_with_handle_complete cb_fn, void *cb_arg)
{
	int lvolerrno;

	if (g_lvol_open_enomem == lvol->lvol_store->lvols_opened) {
		lvolerrno = -ENOMEM;
		g_lvol_open_enomem = -1;
	} else {
		lvolerrno = g_lvolerrno;
	}

	cb_fn(cb_arg, lvol, lvolerrno);
}

uint64_t
spdk_blob_get_num_clusters(struct spdk_blob *b)
{
	return g_num_clusters;
}

/* Simulation of a blob with:
 * - 1 io_unit per cluster
 * - 20 data cluster
 * - only last cluster allocated
 */
uint64_t g_blob_allocated_io_unit_offset = 20;

uint64_t
spdk_blob_get_next_allocated_io_unit(struct spdk_blob *blob, uint64_t offset)
{
	if (offset <= g_blob_allocated_io_unit_offset) {
		return g_blob_allocated_io_unit_offset;
	} else {
		return UINT64_MAX;
	}
}

uint64_t
spdk_blob_get_next_unallocated_io_unit(struct spdk_blob *blob, uint64_t offset)
{
	if (offset < g_blob_allocated_io_unit_offset) {
		return offset;
	} else {
		return UINT64_MAX;
	}
}

/* Clone entries of the destroyed lvol's blob: g_ut_clone_count in total, of
 * which g_ut_phantom_clones have no open blob (spdk_bs_drop_unopened_clone_entries
 * drops those). */
static size_t g_ut_clone_count;
static size_t g_ut_phantom_clones;
static int g_ut_drop_calls;

int
spdk_blob_get_clones(struct spdk_blob_store *bs, spdk_blob_id blobid, spdk_blob_id *ids,
		     size_t *count)
{
	*count = g_ut_clone_count;
	return 0;
}

int
spdk_bs_drop_unopened_clone_entries(struct spdk_blob_store *bs, spdk_blob_id snapshot_id)
{
	int dropped = (int)g_ut_phantom_clones;

	g_ut_drop_calls++;
	g_ut_clone_count -= g_ut_phantom_clones;
	g_ut_phantom_clones = 0;
	return dropped;
}

spdk_blob_id
spdk_blob_get_parent_snapshot(struct spdk_blob_store *bs, spdk_blob_id blobid)
{
	return 0;
}

bool g_blob_is_read_only = false;

bool
spdk_blob_is_read_only(struct spdk_blob *blob)
{
	return g_blob_is_read_only;
}

bool
spdk_blob_is_snapshot(struct spdk_blob *blob)
{
	return false;
}

bool
spdk_blob_is_clone(struct spdk_blob *blob)
{
	return false;
}

bool
spdk_blob_is_thin_provisioned(struct spdk_blob *blob)
{
	return false;
}

static struct spdk_lvol *_lvol_create(struct spdk_lvol_store *lvs);

int
spdk_lvol_create_esnap_clone(const void *esnap_id, uint32_t id_len, uint64_t size_bytes,
			     struct spdk_lvol_store *lvs, const char *clone_name,
			     spdk_lvol_op_with_handle_complete cb_fn, void *cb_arg)
{
	struct spdk_lvol *lvol;

	lvol = _lvol_create(lvs);
	snprintf(lvol->name, sizeof(lvol->name), "%s", clone_name);

	cb_fn(cb_arg, lvol, 0);
	return 0;
}

static void
lvs_load(struct spdk_bs_dev *dev, const struct spdk_lvs_opts *lvs_opts,
	 spdk_lvs_op_with_handle_complete cb_fn, void *cb_arg)
{
	struct spdk_lvol_store *lvs = NULL;
	int i;
	int lvserrno = g_lvserrno;

	if (lvserrno != 0) {
		/* On error blobstore destroys bs_dev itself,
		 * by puttin back io channels.
		 * This operation is asynchronous, and completed
		 * after calling the callback for lvol. */
		cb_fn(cb_arg, g_lvol_store, lvserrno);
		dev->destroy(dev);
		return;
	}

	lvs = calloc(1, sizeof(*lvs));
	SPDK_CU_ASSERT_FATAL(lvs != NULL);
	lvs->blobstore = calloc(1, sizeof(*lvs->blobstore));
	lvs->blobstore->esnap_bs_dev_create = lvs_opts->esnap_bs_dev_create;
	SPDK_CU_ASSERT_FATAL(lvs->blobstore != NULL);
	TAILQ_INIT(&lvs->lvols);
	TAILQ_INIT(&lvs->pending_lvols);
	TAILQ_INIT(&lvs->retry_open_lvols);
	spdk_uuid_generate(&lvs->uuid);
	lvs->bs_dev = dev;
	for (i = 0; i < g_num_lvols; i++) {
		/* Like the lvol library's load: loaded from the blobs, not opened yet
		 * (examine takes the reference). */
		struct spdk_lvol *lvol = _lvol_create(lvs);

		lvol->ref_count = 0;
		lvs->lvol_count++;
	}

	cb_fn(cb_arg, lvs, lvserrno);
}

void
spdk_lvs_load(struct spdk_bs_dev *dev,
	      spdk_lvs_op_with_handle_complete cb_fn, void *cb_arg)
{
	lvs_load(dev, NULL, cb_fn, cb_arg);
}

void
spdk_lvs_load_ext(struct spdk_bs_dev *bs_dev, const struct spdk_lvs_opts *lvs_opts,
		  spdk_lvs_op_with_handle_complete cb_fn, void *cb_arg)
{
	lvs_load(bs_dev, lvs_opts, cb_fn, cb_arg);
}

int
spdk_bs_bdev_claim(struct spdk_bs_dev *bs_dev, struct spdk_bdev_module *module)
{
	if (lvol_already_opened == true) {
		return -EPERM;
	}

	lvol_already_opened = true;

	return 0;
}

static void
_spdk_bdev_unregister_cb(void *cb_arg, int rc)
{
	CU_ASSERT(rc == 0);
}

void
spdk_bdev_unregister(struct spdk_bdev *vbdev, spdk_bdev_unregister_cb cb_fn, void *cb_arg)
{
	int rc;

	SPDK_CU_ASSERT_FATAL(vbdev != NULL);
	vbdev->internal.unregister_cb = cb_fn;
	vbdev->internal.unregister_ctx = cb_arg;

	rc = vbdev->fn_table->destruct(vbdev->ctxt);
	CU_ASSERT(rc == 1);
}

uint64_t
spdk_bs_get_page_size(struct spdk_blob_store *bs)
{
	return SPDK_BS_PAGE_SIZE;
}

uint64_t
spdk_bs_get_io_unit_size(struct spdk_blob_store *bs)
{
	return SPDK_BS_PAGE_SIZE;
}

int
spdk_bdev_create_bs_dev_ext(const char *bdev_name, spdk_bdev_event_cb_t event_cb,
			    void *event_ctx, struct spdk_bs_dev **_bs_dev)
{
	struct spdk_bdev_bs_dev_opts opts = {};

	return spdk_bdev_create_bs_dev(bdev_name, true, &opts, sizeof(opts), event_cb, event_ctx, _bs_dev);
}

void
spdk_lvs_opts_init(struct spdk_lvs_opts *opts)
{
	opts->cluster_sz = SPDK_LVS_OPTS_CLUSTER_SZ;
	opts->clear_method = LVS_CLEAR_WITH_UNMAP;
	opts->num_md_pages_per_cluster_ratio = 100;
	memset(opts->name, 0, sizeof(opts->name));
}

int
spdk_lvs_init(struct spdk_bs_dev *bs_dev, struct spdk_lvs_opts *o,
	      spdk_lvs_op_with_handle_complete cb_fn, void *cb_arg)
{
	struct spdk_lvol_store *lvs;
	int error = 0;

	if (lvol_store_initialize_fail) {
		return -1;
	}

	if (lvol_store_initialize_cb_fail) {
		bs_dev->destroy(bs_dev);
		lvs = NULL;
		error = -1;
	} else {
		lvs = calloc(1, sizeof(*lvs));
		SPDK_CU_ASSERT_FATAL(lvs != NULL);
		TAILQ_INIT(&lvs->lvols);
		TAILQ_INIT(&lvs->pending_lvols);
		spdk_uuid_generate(&lvs->uuid);
		snprintf(lvs->name, sizeof(lvs->name), "%s", o->name);
		lvs->bs_dev = bs_dev;
		error = 0;
	}
	cb_fn(cb_arg, lvs, error);

	return 0;
}

/* Set by a test whose lvolstore is not the fake's to free: the unload records whether
 * the reservation hub still pointed at the lvolstore when it was asked to unload it,
 * and completes. */
static bool g_unload_record_only;
static bool g_unload_saw_hub_attached;
struct vbdev_lvol_resv_hub;
static struct vbdev_lvol_resv_hub *g_unload_watch_hub;
static bool ut_hub_attached(struct vbdev_lvol_resv_hub *hub);

int
spdk_lvs_unload(struct spdk_lvol_store *lvs, spdk_lvs_op_complete cb_fn, void *cb_arg)
{
	struct spdk_lvol *lvol, *tmp;

	if (g_unload_record_only) {
		g_unload_saw_hub_attached = ut_hub_attached(g_unload_watch_hub);
		if (cb_fn != NULL) {
			cb_fn(cb_arg, 0);
		}
		return 0;
	}

	TAILQ_FOREACH_SAFE(lvol, &lvs->lvols, link, tmp) {
		TAILQ_REMOVE(&lvs->lvols, lvol, link);
		free(lvol);
	}
	g_lvol_store = NULL;

	lvs->bs_dev->destroy(lvs->bs_dev);
	free(lvs->blobstore);
	free(lvs);

	if (cb_fn != NULL) {
		cb_fn(cb_arg, 0);
	}

	return 0;
}

int
spdk_lvs_destroy(struct spdk_lvol_store *lvs, spdk_lvs_op_complete cb_fn,
		 void *cb_arg)
{
	struct spdk_lvol *lvol, *tmp;
	char *alias;

	TAILQ_FOREACH_SAFE(lvol, &lvs->lvols, link, tmp) {
		TAILQ_REMOVE(&lvs->lvols, lvol, link);

		alias = spdk_sprintf_alloc("%s/%s", lvs->name, lvol->name);
		if (alias == NULL) {
			SPDK_ERRLOG("Cannot alloc memory for alias\n");
			return -1;
		}
		spdk_bdev_alias_del(lvol->bdev, alias);

		free(alias);
		free(lvol);
	}
	g_lvol_store = NULL;

	lvs->bs_dev->destroy(lvs->bs_dev);
	free(lvs->blobstore);
	free(lvs);

	if (cb_fn != NULL) {
		cb_fn(cb_arg, 0);
	}

	return 0;
}

void
spdk_lvol_resize(struct spdk_lvol *lvol, size_t sz,  spdk_lvol_op_complete cb_fn, void *cb_arg)
{
	g_num_clusters = spdk_divide_round_up(sz, spdk_bs_get_cluster_size(lvol->lvol_store->blobstore));
	cb_fn(cb_arg, 0);
}

void
spdk_lvol_set_read_only(struct spdk_lvol *lvol, spdk_lvol_op_complete cb_fn, void *cb_arg)
{
	cb_fn(cb_arg, 0);
}

int
spdk_bdev_notify_blockcnt_change(struct spdk_bdev *bdev, uint64_t size)
{
	bdev->blockcnt = size;
	return 0;
}

uint64_t
spdk_bs_get_cluster_size(struct spdk_blob_store *bs)
{
	return g_cluster_size;
}

struct spdk_bdev *
spdk_bdev_get_by_name(const char *bdev_name)
{
	struct spdk_uuid uuid;
	int rc, i;

	if (g_bdev.name != NULL && !strcmp(g_bdev.name, bdev_name)) {
		return &g_bdev;
	}

	rc = spdk_uuid_parse(&uuid, bdev_name);
	if (rc == 0 && spdk_uuid_compare(&uuid, &g_bdev.uuid) == 0) {
		return &g_bdev;
	}

	for (i = 0; i < UT_MAX_REMOTE_BDEVS; i++) {
		if (g_ut_remote_bdevs[i] != NULL && !strcmp(g_ut_remote_bdevs[i]->name, bdev_name)) {
			return g_ut_remote_bdevs[i];
		}
	}

	return NULL;
}

int
spdk_bdev_open_ext(const char *bdev_name, bool write, spdk_bdev_event_cb_t event_cb,
		   void *event_ctx, struct spdk_bdev_desc **_desc)
{
	struct spdk_bdev_desc *desc;
	struct spdk_bdev *bdev;
	int i;

	bdev = spdk_bdev_get_by_name(bdev_name);
	if (bdev == NULL) {
		return -ENODEV;
	}

	desc = calloc(1, sizeof(*desc));
	if (desc == NULL) {
		return -ENOMEM;
	}

	desc->bdev = bdev;
	desc->write = write;
	desc->event_cb = event_cb;
	desc->event_ctx = event_ctx;
	for (i = 0; i < UT_MAX_DESCS; i++) {
		if (g_ut_descs[i] == NULL) {
			g_ut_descs[i] = desc;
			break;
		}
	}
	SPDK_CU_ASSERT_FATAL(i < UT_MAX_DESCS);
	g_ut_bdev_opens++;
	*_desc = desc;
	return 0;
}

void
spdk_bdev_close(struct spdk_bdev_desc *desc)
{
	int i;

	for (i = 0; i < UT_MAX_DESCS; i++) {
		if (g_ut_descs[i] == desc) {
			g_ut_descs[i] = NULL;
		}
	}
	g_ut_bdev_closes++;
	g_ut_bdev_close_thread = spdk_get_thread();
	free(desc);
}

struct spdk_bdev *
spdk_bdev_desc_get_bdev(struct spdk_bdev_desc *desc)
{
	return desc->bdev;
}

void
spdk_lvol_close(struct spdk_lvol *lvol, spdk_lvol_op_complete cb_fn, void *cb_arg)
{
	lvol->ref_count--;

	SPDK_CU_ASSERT_FATAL(cb_fn != NULL);
	cb_fn(cb_arg, 0);
}

bool
spdk_lvol_deletable(struct spdk_lvol *lvol)
{
	return true;
}

void
spdk_lvol_destroy(struct spdk_lvol *lvol, spdk_lvol_op_complete cb_fn, void *cb_arg)
{
	extern void grp_record_destroy(void);

	grp_record_destroy();
	if (lvol->ref_count != 0) {
		cb_fn(cb_arg, -ENODEV);
		return;
	}

	TAILQ_REMOVE(&lvol->lvol_store->lvols, lvol, link);

	SPDK_CU_ASSERT_FATAL(cb_fn != NULL);
	cb_fn(cb_arg, 0);

	g_lvol = NULL;
	free(lvol);
}

void
spdk_lvol_destroy_async(struct spdk_lvol *lvol, spdk_lvol_op_complete cb_fn, void *cb_arg)
{
	{
		extern void grp_record_destroy_async(void);

		grp_record_destroy_async();
	}
	if (lvol->ref_count != 0) {
		cb_fn(cb_arg, -ENODEV);
		return;
	}

	TAILQ_REMOVE(&lvol->lvol_store->lvols, lvol, link);

	SPDK_CU_ASSERT_FATAL(cb_fn != NULL);
	cb_fn(cb_arg, 0);

	g_lvol = NULL;
	free(lvol);
}

static int g_ut_io_completes;

void
spdk_bdev_io_complete(struct spdk_bdev_io *bdev_io, enum spdk_bdev_io_status status)
{
	g_ut_io_completes++;
	bdev_io->internal.status = status;
}

struct spdk_io_channel *spdk_lvol_get_io_channel(struct spdk_lvol *lvol)
{
	CU_ASSERT(lvol == g_lvol);
	return g_ch;
}

/* set by a test that wants a READ to go on to the blob read */
static bool g_ut_get_buf_inline;

void
spdk_bdev_io_get_buf(struct spdk_bdev_io *bdev_io, spdk_bdev_io_get_buf_cb cb, uint64_t len)
{
	CU_ASSERT(cb == lvol_get_buf_cb);
	if (g_ut_get_buf_inline) {
		cb(g_ch, bdev_io, true);
	}
}

/*
 * Blob write, write-zeroes and unmap fakes complete inline with
 * g_ut_blob_rc, which defaults to 0.
 * Set g_ut_blob_keep to let the test choose when to complete the callback
 * through ut_blob_complete.
 */
static int g_ut_blob_writev_calls;
static int g_ut_blob_wz_calls;
static int g_ut_blob_unmap_calls;
static int g_ut_blob_readv_calls;
static int g_ut_blob_rc;
static bool g_ut_blob_keep;
static spdk_blob_op_complete g_ut_blob_cb;
static void *g_ut_blob_cb_arg;

static void
ut_blob_io_done(int *calls, spdk_blob_op_complete cb_fn, void *cb_arg)
{
	(*calls)++;
	if (g_ut_blob_keep) {
		g_ut_blob_cb = cb_fn;
		g_ut_blob_cb_arg = cb_arg;
		return;
	}
	cb_fn(cb_arg, g_ut_blob_rc);
}

/*
 * What the blob IO fakes expect: by default the lvol of the tests (blob NULL),
 * g_ch and g_io's offset. A test of a hublvol write sets the mapped lvol's
 * blob, its channel and the decoded offset instead.
 */
static struct {
	bool			set;
	struct spdk_blob	*blob;
	struct spdk_io_channel	*channel;
	uint64_t		offset;
} g_ut_blob_expect;

static void
ut_blob_io_check(struct spdk_blob *blob, struct spdk_io_channel *channel, uint64_t offset,
		 uint64_t length)
{
	if (g_ut_blob_expect.set) {
		CU_ASSERT(blob == g_ut_blob_expect.blob);
		CU_ASSERT(channel == g_ut_blob_expect.channel);
		CU_ASSERT(offset == g_ut_blob_expect.offset);
	} else {
		CU_ASSERT(blob == NULL);
		CU_ASSERT(channel == g_ch);
		CU_ASSERT(offset == g_io->u.bdev.offset_blocks);
	}
	CU_ASSERT(length == g_io->u.bdev.num_blocks);
}

/* Complete the kept blob IO; the callback may submit the next one. */
static void
ut_blob_complete(int bserrno)
{
	spdk_blob_op_complete cb_fn = g_ut_blob_cb;
	void *cb_arg = g_ut_blob_cb_arg;

	SPDK_CU_ASSERT_FATAL(cb_fn != NULL);
	g_ut_blob_cb = NULL;
	g_ut_blob_cb_arg = NULL;
	cb_fn(cb_arg, bserrno);
}

void
spdk_blob_io_read(struct spdk_blob *blob, struct spdk_io_channel *channel,
		  void *payload, uint64_t offset, uint64_t length,
		  spdk_blob_op_complete cb_fn, void *cb_arg)
{
	ut_blob_io_check(blob, channel, offset, length);
	cb_fn(cb_arg, 0);
}

void
spdk_blob_io_write(struct spdk_blob *blob, struct spdk_io_channel *channel,
		   void *payload, uint64_t offset, uint64_t length,
		   spdk_blob_op_complete cb_fn, void *cb_arg)
{
	ut_blob_io_check(blob, channel, offset, length);
	cb_fn(cb_arg, 0);
}

void
spdk_blob_io_unmap(struct spdk_blob *blob, struct spdk_io_channel *channel,
		   uint64_t offset, uint64_t length, spdk_blob_op_complete cb_fn, void *cb_arg)
{
	ut_blob_io_check(blob, channel, offset, length);
	ut_blob_io_done(&g_ut_blob_unmap_calls, cb_fn, cb_arg);
}

void
spdk_blob_io_write_zeroes(struct spdk_blob *blob, struct spdk_io_channel *channel,
			  uint64_t offset, uint64_t length, spdk_blob_op_complete cb_fn, void *cb_arg)
{
	ut_blob_io_check(blob, channel, offset, length);
	ut_blob_io_done(&g_ut_blob_wz_calls, cb_fn, cb_arg);
}

void
spdk_blob_io_writev(struct spdk_blob *blob, struct spdk_io_channel *channel,
		    struct iovec *iov, int iovcnt, uint64_t offset, uint64_t length,
		    spdk_blob_op_complete cb_fn, void *cb_arg)
{
	ut_blob_io_check(blob, channel, offset, length);
	cb_fn(cb_arg, 0);
}

void
spdk_blob_io_writev_ext(struct spdk_blob *blob, struct spdk_io_channel *channel,
			struct iovec *iov, int iovcnt, uint64_t offset, uint64_t length,
			spdk_blob_op_complete cb_fn, void *cb_arg,
			struct spdk_blob_ext_io_opts *io_opts)
{
	struct vbdev_lvol_io *lvol_io = (struct vbdev_lvol_io *)g_io->driver_ctx;

	ut_blob_io_check(blob, channel, offset, length);
	CU_ASSERT(io_opts == &lvol_io->ext_io_opts);
	CU_ASSERT(iov == g_io->u.bdev.iovs);
	CU_ASSERT(iovcnt == g_io->u.bdev.iovcnt);
	g_ext_api_called = true;
	ut_blob_io_done(&g_ut_blob_writev_calls, cb_fn, cb_arg);
}

void
spdk_blob_io_readv(struct spdk_blob *blob, struct spdk_io_channel *channel,
		   struct iovec *iov, int iovcnt, uint64_t offset, uint64_t length,
		   spdk_blob_op_complete cb_fn, void *cb_arg)
{
	ut_blob_io_check(blob, channel, offset, length);
	cb_fn(cb_arg, 0);
}

void
spdk_blob_io_readv_ext(struct spdk_blob *blob, struct spdk_io_channel *channel,
		       struct iovec *iov, int iovcnt, uint64_t offset, uint64_t length,
		       spdk_blob_op_complete cb_fn, void *cb_arg,
		       struct spdk_blob_ext_io_opts *io_opts)
{
	struct vbdev_lvol_io *lvol_io = (struct vbdev_lvol_io *)g_io->driver_ctx;

	ut_blob_io_check(blob, channel, offset, length);
	CU_ASSERT(io_opts == &lvol_io->ext_io_opts);
	g_ext_api_called = true;
	g_ut_blob_readv_calls++;
	cb_fn(cb_arg, 0);
}

void
spdk_bdev_module_list_add(struct spdk_bdev_module *bdev_module)
{
}

const char *
spdk_bdev_get_name(const struct spdk_bdev *bdev)
{
	return bdev->name;
}

uint32_t
spdk_bdev_get_block_size(const struct spdk_bdev *bdev)
{
	return bdev->blocklen;
}

uint64_t
spdk_bdev_get_num_blocks(const struct spdk_bdev *bdev)
{
	return bdev->blockcnt;
}

int
spdk_bdev_register(struct spdk_bdev *vbdev)
{
	TAILQ_INIT(&vbdev->aliases);

	g_registered_bdevs++;
	return 0;
}

void
spdk_bdev_module_examine_done(struct spdk_bdev_module *module)
{
	SPDK_CU_ASSERT_FATAL(g_examine_done != true);
	g_examine_done = true;
}

static struct spdk_lvol *
_lvol_create(struct spdk_lvol_store *lvs)
{
	struct spdk_lvol *lvol = calloc(1, sizeof(*lvol));

	SPDK_CU_ASSERT_FATAL(lvol != NULL);

	lvol->lvol_store = lvs;
	lvol->ref_count++;
	snprintf(lvol->unique_id, sizeof(lvol->unique_id), "%s", "UNIT_TEST_UUID");

	TAILQ_INSERT_TAIL(&lvol->lvol_store->lvols, lvol, link);

	return lvol;
}

int
spdk_lvol_create(struct spdk_lvol_store *lvs, const char *name, size_t sz,
		 bool thin_provision, enum lvol_clear_method clear_method, uint8_t geometry, spdk_lvol_op_with_handle_complete cb_fn,
		 void *cb_arg)
{
	struct spdk_lvol *lvol;

	lvol = _lvol_create(lvs);
	snprintf(lvol->name, sizeof(lvol->name), "%s", name);
	g_num_clusters = spdk_divide_round_up(sz, spdk_bs_get_cluster_size(lvol->lvol_store->blobstore));
	cb_fn(cb_arg, lvol, 0);

	return 0;
}

/* --- consistency-group snapshot test harness -------------------------------
 * Records the group state machine's calls in order ('F' freeze, 'S' snapshot,
 * 'U' unfreeze, 'D' destroy/GC) with the member index, and simulates the
 * per-blob freeze refcount so the tests can PROVE each snapshot is taken
 * while its blob is frozen.
 */
#define GRP_EV_MAX 64
static char g_grp_events[GRP_EV_MAX][8];
static int g_grp_event_count;
static struct spdk_blob *g_grp_blobs[GRP_EV_MAX];
static int g_grp_freeze_cnt[GRP_EV_MAX];
static int g_grp_snapshot_fail_at;     /* 1-based call number to fail; 0 = never */
static int g_grp_snapshot_calls;
static int g_grp_freeze_fail_at;       /* 1-based freeze call to fail; 0 = never */
static int g_grp_freeze_calls;
static int g_grp_snap_taken_while_frozen;
static int g_grp_unfreeze_fail_at;     /* 1-based unfreeze call to fail with -ENOMEM; 0 = never */
static int g_grp_unfreeze_calls;
/* Called after the n-th successful freeze / the n-th snapshot submission. */
static void (*g_grp_freeze_hook)(int call);
static void (*g_grp_snapshot_hook)(int call);
/* 1-based snapshot call whose completion is held back (a stuck member); 0 = never. */
static int g_grp_snapshot_defer_at;
static spdk_lvol_op_with_handle_complete g_grp_deferred_cb;
static void *g_grp_deferred_arg;
static struct spdk_lvol *g_grp_deferred_lvol;

static void
grp_reset(void)
{
	g_grp_unfreeze_fail_at = 0;
	g_grp_unfreeze_calls = 0;
	g_grp_freeze_hook = NULL;
	g_grp_snapshot_hook = NULL;
	g_grp_snapshot_defer_at = 0;
	g_grp_deferred_cb = NULL;
	g_grp_deferred_arg = NULL;
	g_grp_deferred_lvol = NULL;
	memset(g_grp_events, 0, sizeof(g_grp_events));
	memset(g_grp_blobs, 0, sizeof(g_grp_blobs));
	memset(g_grp_freeze_cnt, 0, sizeof(g_grp_freeze_cnt));
	g_grp_event_count = 0;
	g_grp_snapshot_fail_at = 0;
	g_grp_snapshot_calls = 0;
	g_grp_freeze_fail_at = 0;
	g_grp_freeze_calls = 0;
	g_grp_snap_taken_while_frozen = 0;
}

void grp_record_destroy(void);
void grp_record_destroy_async(void);
static void grp_event(char kind, int idx);

void
grp_record_destroy(void)
{
	/* Only meaningful while a group test is recording. */
	if (g_grp_event_count > 0) {
		grp_event('D', 0);
	}
}

void
grp_record_destroy_async(void)
{
	if (g_grp_event_count > 0) {
		grp_event('d', 0);
	}
}

static void
grp_event(char kind, int idx)
{
	if (g_grp_event_count < GRP_EV_MAX) {
		snprintf(g_grp_events[g_grp_event_count], sizeof(g_grp_events[0]),
			 "%c%d", kind, idx);
		g_grp_event_count++;
	}
}

static int *
grp_freeze_slot(struct spdk_blob *blob)
{
	int i;

	for (i = 0; i < GRP_EV_MAX; i++) {
		if (g_grp_blobs[i] == blob) {
			return &g_grp_freeze_cnt[i];
		}
		if (g_grp_blobs[i] == NULL) {
			g_grp_blobs[i] = blob;
			return &g_grp_freeze_cnt[i];
		}
	}
	return &g_grp_freeze_cnt[0];
}

static int
grp_blob_index(struct spdk_blob *blob)
{
	int i;

	for (i = 0; i < GRP_EV_MAX; i++) {
		if (g_grp_blobs[i] == blob) {
			return i;
		}
	}
	return -1;
}

void
spdk_blob_group_freeze_io(struct spdk_blob *blob, spdk_blob_op_complete cb_fn, void *cb_arg)
{
	g_grp_freeze_calls++;
	if (g_grp_freeze_fail_at && g_grp_freeze_calls == g_grp_freeze_fail_at) {
		grp_event('f', grp_blob_index(blob) >= 0 ? grp_blob_index(blob) : g_grp_freeze_calls - 1);
		cb_fn(cb_arg, -EBUSY);
		return;
	}
	(*grp_freeze_slot(blob))++;
	grp_event('F', grp_blob_index(blob));
	if (g_grp_freeze_hook) {
		g_grp_freeze_hook(g_grp_freeze_calls);
	}
	cb_fn(cb_arg, 0);
}

void
spdk_blob_group_unfreeze_io(struct spdk_blob *blob, spdk_blob_op_complete cb_fn, void *cb_arg)
{
	int *slot = grp_freeze_slot(blob);

	g_grp_unfreeze_calls++;
	if (g_grp_unfreeze_fail_at && g_grp_unfreeze_calls == g_grp_unfreeze_fail_at) {
		/* Like the real one: -ENOMEM before anything moves, the blob stays frozen. */
		grp_event('u', grp_blob_index(blob));
		cb_fn(cb_arg, -ENOMEM);
		return;
	}
	if (*slot > 0) {
		(*slot)--;
	}
	grp_event('U', grp_blob_index(blob));
	cb_fn(cb_arg, 0);
}

void
spdk_lvol_create_snapshot(struct spdk_lvol *lvol, const char *snapshot_name,
			  spdk_lvol_op_with_handle_complete cb_fn, void *cb_arg)
{
	struct spdk_lvol *snap;
	int bidx = grp_blob_index(lvol->blob);

	g_grp_snapshot_calls++;
	if (bidx >= 0) {
		grp_event('S', bidx);
		if (g_grp_freeze_cnt[bidx] > 0) {
			g_grp_snap_taken_while_frozen++;
		}
	}
	if (g_grp_snapshot_hook) {
		g_grp_snapshot_hook(g_grp_snapshot_calls);
	}
	if (g_grp_snapshot_fail_at && g_grp_snapshot_calls == g_grp_snapshot_fail_at) {
		cb_fn(cb_arg, NULL, -EIO);
		return;
	}
	if (g_grp_snapshot_defer_at && g_grp_snapshot_calls == g_grp_snapshot_defer_at) {
		g_grp_deferred_cb = cb_fn;
		g_grp_deferred_arg = cb_arg;
		g_grp_deferred_lvol = lvol;
		return;
	}

	snap = _lvol_create(lvol->lvol_store);
	snprintf(snap->name, sizeof(snap->name), "%s", snapshot_name);
	cb_fn(cb_arg, snap, 0);
}

void
spdk_lvol_create_clone(struct spdk_lvol *lvol, const char *clone_name,
		       spdk_lvol_op_with_handle_complete cb_fn, void *cb_arg)
{
	struct spdk_lvol *clone;

	clone = _lvol_create(lvol->lvol_store);
	snprintf(clone->name, sizeof(clone->name), "%s", clone_name);
	cb_fn(cb_arg, clone, 0);
}

bool
spdk_lvs_notify_hotplug(const void *esnap_id, uint32_t id_len,
			spdk_lvol_op_with_handle_complete cb_fn, void *cb_arg)
{
	struct spdk_uuid uuid = { 0 };
	char uuid_str[SPDK_UUID_STRING_LEN] = "bad";

	CU_ASSERT(id_len == SPDK_UUID_STRING_LEN);
	CU_ASSERT(spdk_uuid_parse(&uuid, esnap_id) == 0);
	CU_ASSERT(spdk_uuid_fmt_lower(uuid_str, sizeof(uuid_str), &uuid) == 0);
	CU_ASSERT(strcmp(esnap_id, uuid_str) == 0);

	return g_bdev_is_missing;
}

int
spdk_lvol_shallow_copy(struct spdk_lvol *lvol, struct spdk_bs_dev *ext_dev,
		       spdk_blob_shallow_copy_status status_cb_fn, void *status_cb_arg,
		       spdk_lvol_op_complete cb_fn, void *cb_arg)
{
	if (lvol == NULL) {
		return -ENODEV;
	}

	if (ext_dev == NULL) {
		return -ENODEV;
	}

	cb_fn(cb_arg, 0);
	return 0;
}

void
spdk_lvol_set_external_parent(struct spdk_lvol *lvol, const void *esnap_id, uint32_t id_len,
			      spdk_lvol_op_complete cb_fn, void *cb_arg)
{
	cb_fn(cb_arg, 0);
}

static void
lvol_store_op_complete(void *cb_arg, int lvserrno)
{
	g_lvserrno = lvserrno;
	return;
}

static void
lvol_store_op_with_handle_complete(void *cb_arg, struct spdk_lvol_store *lvs, int lvserrno)
{
	g_lvserrno = lvserrno;
	g_lvol_store = lvs;
	return;
}

static void
vbdev_lvol_create_complete(void *cb_arg, struct spdk_lvol *lvol, int lvolerrno)
{
	g_lvolerrno = lvolerrno;
	g_lvol = lvol;
}

static void
vbdev_lvol_resize_complete(void *cb_arg, int lvolerrno)
{
	g_lvolerrno = lvolerrno;
}

static void
vbdev_lvol_set_read_only_complete(void *cb_arg, int lvolerrno)
{
	g_lvolerrno = lvolerrno;
}

static void
vbdev_lvol_rename_complete(void *cb_arg, int lvolerrno)
{
	g_lvolerrno = lvolerrno;
}

static int
ut_init_bdev(char *bdev_name, const char *uuid_str)
{
	memset(&g_bdev, 0, sizeof(g_bdev));
	g_bdev.name = bdev_name;
	SPDK_CU_ASSERT_FATAL(spdk_uuid_parse(&g_bdev.uuid, uuid_str) == 0);
	lvol_already_opened = false;
	return 0;
}

static void
vbdev_lvol_shallow_copy_complete(void *cb_arg, int lvolerrno)
{
	g_lvolerrno = lvolerrno;
}

static void
vbdev_lvol_op_complete(void *cb_arg, int lvolerrno)
{
	g_lvolerrno = lvolerrno;
}

static void
ut_lvs_destroy(void)
{
	int rc = 0;
	int sz = 10;
	struct spdk_lvol_store *lvs;

	ut_init_bdev(DEFAULT_BDEV_NAME, DEFAULT_BDEV_UUID);

	/* Lvol store is successfully created */
	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "lvs", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvserrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol_store != NULL);
	CU_ASSERT(g_lvol_store->bs_dev != NULL);

	lvs = g_lvol_store;
	g_lvol_store = NULL;

	spdk_uuid_generate(&lvs->uuid);

	/* Successfully create lvol, which should be unloaded with lvs later */
	g_lvolerrno = -1;
	rc = vbdev_lvol_create(lvs, "lvol", sz, false, LVOL_CLEAR_WITH_DEFAULT, 0, 0, vbdev_lvol_create_complete,
			       NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvolerrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol != NULL);

	/* Unload lvol store */
	vbdev_lvs_destruct(lvs, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	CU_ASSERT(g_lvserrno == 0);
	CU_ASSERT(g_lvol_store == NULL);
}

static void
assert_blockcnt(struct spdk_lvol *lvol, int sz)
{
	CU_ASSERT(lvol->bdev->blockcnt == spdk_divide_round_up(sz, g_cluster_size) *
		  (g_cluster_size / lvol->bdev->blocklen));
}

static void
ut_lvol_init(void)
{
	struct spdk_lvol_store *lvs;
	int sz = 10;
	int rc;

	ut_init_bdev(DEFAULT_BDEV_NAME, DEFAULT_BDEV_UUID);

	/* Lvol store is successfully created */
	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "lvs", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvserrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol_store != NULL);
	CU_ASSERT(g_lvol_store->bs_dev != NULL);
	lvs = g_lvol_store;

	/* Successful lvol create */
	g_lvolerrno = -1;
	rc = vbdev_lvol_create(lvs, "lvol", sz, false, LVOL_CLEAR_WITH_DEFAULT, 0, 0, vbdev_lvol_create_complete,
			       NULL);
	SPDK_CU_ASSERT_FATAL(rc == 0);
	CU_ASSERT(g_lvol != NULL);
	CU_ASSERT(g_lvol->bdev != NULL);
	CU_ASSERT(g_lvolerrno == 0);
	assert_blockcnt(g_lvol, sz);

	/* Successful lvol destroy */
	vbdev_lvol_destroy(g_lvol, lvol_store_op_complete, NULL, false);
	CU_ASSERT(g_lvol == NULL);

	/* Destroy lvol store */
	vbdev_lvs_destruct(lvs, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	CU_ASSERT(g_lvserrno == 0);
	CU_ASSERT(g_lvol_store == NULL);
}


/* --- consistency-group snapshot tests -------------------------------------- */

static struct vbdev_lvol_group_snap_entry g_grp_entries[4];
static int g_grp_done_rc;
static int g_grp_done_called;

static void
grp_snapshot_done(void *cb_arg, struct vbdev_lvol_group_snap_entry *entries,
		  uint32_t count, int lvolerrno)
{
	g_grp_done_rc = lvolerrno;
	g_grp_done_called++;
}

static struct spdk_lvol_store *
grp_setup(struct spdk_lvol *lvols[3])
{
	struct spdk_lvol_store *lvs;
	int i, rc;

	ut_init_bdev(DEFAULT_BDEV_NAME, DEFAULT_BDEV_UUID);
	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "lvs", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	SPDK_CU_ASSERT_FATAL(rc == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol_store != NULL);
	for (i = 0; i < 3; i++) {
		g_lvolerrno = -1;
		char lvname[16];
		snprintf(lvname, sizeof(lvname), "grp_lvol%d", i);
		rc = vbdev_lvol_create(g_lvol_store, lvname, 10, false, LVOL_CLEAR_WITH_DEFAULT,
				       0, 0, vbdev_lvol_create_complete, NULL);
		SPDK_CU_ASSERT_FATAL(rc == 0);
		SPDK_CU_ASSERT_FATAL(g_lvol != NULL);
		lvols[i] = g_lvol;
		/* Distinct blob pointers so the freeze-refcount simulation can
		 * track each member separately. */
		lvols[i]->blob = (struct spdk_blob *)(uintptr_t)(0x1000 + i);
	}
	grp_reset();
	/* Pre-register the blobs so event indices match member order. */
	(void)grp_freeze_slot(lvols[0]->blob); g_grp_freeze_cnt[0] = 0;
	(void)grp_freeze_slot(lvols[1]->blob); g_grp_freeze_cnt[1] = 0;
	(void)grp_freeze_slot(lvols[2]->blob); g_grp_freeze_cnt[2] = 0;
	return g_lvol_store;
}

static const char *
grp_events_joined(void)
{
	static char buf[512];
	int i;

	buf[0] = 0;
	for (i = 0; i < g_grp_event_count; i++) {
		strcat(buf, g_grp_events[i]);
		strcat(buf, " ");
	}
	return buf;
}

static void
ut_lvol_group_snapshot_ordering(void)
{
	struct spdk_lvol *lvols[3];
	struct spdk_lvol_store *lvs;

	lvs = grp_setup(lvols);

	g_grp_entries[0] = (struct vbdev_lvol_group_snap_entry){lvols[0], (char *)"s0", NULL};
	g_grp_entries[1] = (struct vbdev_lvol_group_snap_entry){lvols[1], (char *)"s1", NULL};
	g_grp_entries[2] = (struct vbdev_lvol_group_snap_entry){lvols[2], (char *)"s2", NULL};
	g_grp_done_called = 0;
	vbdev_lvol_create_snapshot_group(g_grp_entries, 3, grp_snapshot_done, NULL);

	CU_ASSERT(g_grp_done_called == 1);
	CU_ASSERT(g_grp_done_rc == 0);
	CU_ASSERT(g_grp_entries[0].snap != NULL);
	CU_ASSERT(g_grp_entries[1].snap != NULL);
	CU_ASSERT(g_grp_entries[2].snap != NULL);
	/*
	 * Every member is group-frozen before the first snapshot and unfrozen after the last one:
	 * the members share one frozen window. The snapshots themselves are submitted together
	 * (95ac0d3b5), inside that window.
	 */
	CU_ASSERT(strcmp(grp_events_joined(), "F0 F1 F2 S0 S1 S2 U0 U1 U2 ") == 0);
	CU_ASSERT(g_grp_snap_taken_while_frozen == 3);
	CU_ASSERT(g_grp_freeze_cnt[0] == 0 && g_grp_freeze_cnt[1] == 0 && g_grp_freeze_cnt[2] == 0);

	vbdev_lvs_destruct(lvs, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	grp_reset();
}

static void
ut_lvol_group_snapshot_midfail_unfreezes_then_gcs(void)
{
	struct spdk_lvol *lvols[3];
	struct spdk_lvol_store *lvs;
	const char *ev;
	const char *first_d;

	lvs = grp_setup(lvols);
	g_grp_snapshot_fail_at = 2;      /* second member's snapshot fails */

	g_grp_entries[0] = (struct vbdev_lvol_group_snap_entry){lvols[0], (char *)"s0", NULL};
	g_grp_entries[1] = (struct vbdev_lvol_group_snap_entry){lvols[1], (char *)"s1", NULL};
	g_grp_entries[2] = (struct vbdev_lvol_group_snap_entry){lvols[2], (char *)"s2", NULL};
	g_grp_done_called = 0;
	vbdev_lvol_create_snapshot_group(g_grp_entries, 3, grp_snapshot_done, NULL);

	CU_ASSERT(g_grp_done_called == 1);
	CU_ASSERT(g_grp_done_rc == -EIO);
	/* The partial snapshot was garbage-collected. */
	CU_ASSERT(g_grp_entries[0].snap == NULL);
	CU_ASSERT(g_grp_entries[1].snap == NULL);
	CU_ASSERT(g_grp_entries[2].snap == NULL);
	ev = grp_events_joined();
	/*
	 * All members frozen, every snapshot submitted inside the window (95ac0d3b5), then every
	 * member unfrozen BEFORE the snapshots already taken are garbage-collected.
	 */
	CU_ASSERT(strncmp(ev, "F0 F1 F2 S0 S1 S2 U0 U1 U2 D",
			  strlen("F0 F1 F2 S0 S1 S2 U0 U1 U2 D")) == 0);
	CU_ASSERT(g_grp_snap_taken_while_frozen == 3);
	first_d = strchr(ev, 'D');
	SPDK_CU_ASSERT_FATAL(first_d != NULL);
	CU_ASSERT(strchr(first_d, 'S') == NULL);   /* no snapshot after any delete */
	CU_ASSERT(strchr(first_d, 'U') == NULL);   /* no unfreeze after any delete */
	/* The GC must be the SYNC destroy: the fork's async delete leaves the
	 * blob metadata and the bdev registered, waiting for a control-plane
	 * sync follow-up that never comes for a partial group snapshot
	 * (integration run 2026-08-25: the GC'd bdev stayed visible). */
	CU_ASSERT(strchr(ev, 'd') == NULL);

	vbdev_lvs_destruct(lvs, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	grp_reset();
}

static void
ut_lvol_group_snapshot_freeze_fail_unwinds(void)
{
	struct spdk_lvol *lvols[3];
	struct spdk_lvol_store *lvs;
	const char *ev;

	lvs = grp_setup(lvols);
	g_grp_freeze_fail_at = 2;        /* second member's freeze fails */

	g_grp_entries[0] = (struct vbdev_lvol_group_snap_entry){lvols[0], (char *)"s0", NULL};
	g_grp_entries[1] = (struct vbdev_lvol_group_snap_entry){lvols[1], (char *)"s1", NULL};
	g_grp_entries[2] = (struct vbdev_lvol_group_snap_entry){lvols[2], (char *)"s2", NULL};
	g_grp_done_called = 0;
	vbdev_lvol_create_snapshot_group(g_grp_entries, 3, grp_snapshot_done, NULL);

	/* The freeze taken so far is unwound and nothing is created. */
	CU_ASSERT(g_grp_done_called == 1);
	CU_ASSERT(g_grp_done_rc == -EBUSY);
	CU_ASSERT(g_grp_entries[0].snap == NULL);
	CU_ASSERT(g_grp_entries[1].snap == NULL);
	CU_ASSERT(g_grp_entries[2].snap == NULL);
	ev = grp_events_joined();
	CU_ASSERT(strcmp(ev, "F0 f1 U0 ") == 0);
	CU_ASSERT(strchr(ev, 'S') == NULL);
	CU_ASSERT(strchr(ev, 'D') == NULL);
	CU_ASSERT(g_grp_freeze_cnt[0] == 0);

	vbdev_lvs_destruct(lvs, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	grp_reset();
}

/*
 * A group unfreeze that fails with -ENOMEM leaves the member frozen (nothing moved). The
 * group retries it: the member is unfrozen and the group snapshot still succeeds. Before,
 * the member was skipped and stayed frozen for good, and the whole set was GC'd.
 */
static void
ut_lvol_group_snapshot_unfreeze_nomem_retries(void)
{
	struct spdk_lvol *lvols[3];
	struct spdk_lvol_store *lvs;

	lvs = grp_setup(lvols);
	g_grp_unfreeze_fail_at = 2;      /* second member's unfreeze fails once */

	g_grp_entries[0] = (struct vbdev_lvol_group_snap_entry){lvols[0], (char *)"s0", NULL};
	g_grp_entries[1] = (struct vbdev_lvol_group_snap_entry){lvols[1], (char *)"s1", NULL};
	g_grp_entries[2] = (struct vbdev_lvol_group_snap_entry){lvols[2], (char *)"s2", NULL};
	g_grp_done_called = 0;
	vbdev_lvol_create_snapshot_group(g_grp_entries, 3, grp_snapshot_done, NULL);
	spdk_delay_us(GROUP_SNAP_UNFREEZE_RETRY_US);
	poll_threads();

	CU_ASSERT(g_grp_done_called == 1);
	CU_ASSERT(g_grp_done_rc == 0);
	CU_ASSERT(strcmp(grp_events_joined(), "F0 F1 F2 S0 S1 S2 U0 u1 U1 U2 ") == 0);
	CU_ASSERT(g_grp_freeze_cnt[0] == 0 && g_grp_freeze_cnt[1] == 0 && g_grp_freeze_cnt[2] == 0);
	CU_ASSERT(g_grp_entries[0].snap != NULL);
	CU_ASSERT(g_grp_entries[1].snap != NULL);
	CU_ASSERT(g_grp_entries[2].snap != NULL);

	vbdev_lvs_destruct(lvs, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	grp_reset();
}

static struct spdk_lvol *g_grp_removed_lvol;
static struct spdk_lvol *g_grp_remove_target;
static int g_grp_remove_at;

/* Simulates a delete/close of a member: it leaves the lvstore's list. */
static void
grp_remove_member(int call)
{
	if (call == g_grp_remove_at && g_grp_remove_target != NULL) {
		TAILQ_REMOVE(&g_grp_remove_target->lvol_store->lvols, g_grp_remove_target, link);
		g_grp_removed_lvol = g_grp_remove_target;
		g_grp_remove_target = NULL;
	}
}

static void
grp_restore_member(void)
{
	if (g_grp_removed_lvol != NULL) {
		TAILQ_INSERT_TAIL(&g_grp_removed_lvol->lvol_store->lvols, g_grp_removed_lvol, link);
		g_grp_removed_lvol = NULL;
	}
}

/* A member deleted before it is frozen fails the group (-ENODEV) and is never touched. */
static void
ut_lvol_group_snapshot_member_gone_before_freeze(void)
{
	struct spdk_lvol *lvols[3];
	struct spdk_lvol_store *lvs;
	const char *ev;

	lvs = grp_setup(lvols);
	g_grp_remove_target = lvols[2];
	g_grp_remove_at = 1;             /* member 2 goes away right after member 0 froze */
	g_grp_freeze_hook = grp_remove_member;

	g_grp_entries[0] = (struct vbdev_lvol_group_snap_entry){lvols[0], (char *)"s0", NULL};
	g_grp_entries[1] = (struct vbdev_lvol_group_snap_entry){lvols[1], (char *)"s1", NULL};
	g_grp_entries[2] = (struct vbdev_lvol_group_snap_entry){lvols[2], (char *)"s2", NULL};
	g_grp_done_called = 0;
	vbdev_lvol_create_snapshot_group(g_grp_entries, 3, grp_snapshot_done, NULL);

	CU_ASSERT(g_grp_done_called == 1);
	CU_ASSERT(g_grp_done_rc == -ENODEV);
	ev = grp_events_joined();
	CU_ASSERT(strcmp(ev, "F0 F1 U0 U1 ") == 0);
	CU_ASSERT(g_grp_freeze_cnt[0] == 0 && g_grp_freeze_cnt[1] == 0 && g_grp_freeze_cnt[2] == 0);
	CU_ASSERT(g_grp_entries[0].snap == NULL);
	CU_ASSERT(g_grp_entries[1].snap == NULL);
	CU_ASSERT(g_grp_entries[2].snap == NULL);

	grp_restore_member();
	vbdev_lvs_destruct(lvs, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	grp_reset();
}

/* A member deleted while frozen is not unfrozen through its dangling pointer. */
static void
ut_lvol_group_snapshot_member_gone_while_frozen(void)
{
	struct spdk_lvol *lvols[3];
	struct spdk_lvol_store *lvs;

	lvs = grp_setup(lvols);
	g_grp_remove_target = lvols[1];
	g_grp_remove_at = 3;             /* member 1 goes away during the snapshots */
	g_grp_snapshot_hook = grp_remove_member;

	g_grp_entries[0] = (struct vbdev_lvol_group_snap_entry){lvols[0], (char *)"s0", NULL};
	g_grp_entries[1] = (struct vbdev_lvol_group_snap_entry){lvols[1], (char *)"s1", NULL};
	g_grp_entries[2] = (struct vbdev_lvol_group_snap_entry){lvols[2], (char *)"s2", NULL};
	g_grp_done_called = 0;
	vbdev_lvol_create_snapshot_group(g_grp_entries, 3, grp_snapshot_done, NULL);

	CU_ASSERT(g_grp_done_called == 1);
	CU_ASSERT(g_grp_done_rc == 0);
	CU_ASSERT(strcmp(grp_events_joined(), "F0 F1 F2 S0 S1 S2 U0 U2 ") == 0);

	grp_restore_member();
	vbdev_lvs_destruct(lvs, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	grp_reset();
}

/*
 * One member's snapshot never completes: after GROUP_SNAP_TIMEOUT_US the group lets go of
 * every member and fails with -ETIMEDOUT; the snapshots, including the late one, are
 * garbage-collected once the late one completes.
 */
static void
ut_lvol_group_snapshot_stuck_member_times_out(void)
{
	struct spdk_lvol *lvols[3];
	struct spdk_lvol_store *lvs;
	struct spdk_lvol *snap;
	const char *ev;

	lvs = grp_setup(lvols);
	g_grp_snapshot_defer_at = 2;     /* member 1's snapshot is stuck */

	g_grp_entries[0] = (struct vbdev_lvol_group_snap_entry){lvols[0], (char *)"s0", NULL};
	g_grp_entries[1] = (struct vbdev_lvol_group_snap_entry){lvols[1], (char *)"s1", NULL};
	g_grp_entries[2] = (struct vbdev_lvol_group_snap_entry){lvols[2], (char *)"s2", NULL};
	g_grp_done_called = 0;
	vbdev_lvol_create_snapshot_group(g_grp_entries, 3, grp_snapshot_done, NULL);
	poll_threads();
	CU_ASSERT(g_grp_done_called == 0);
	CU_ASSERT(g_grp_freeze_cnt[0] == 1 && g_grp_freeze_cnt[1] == 1 && g_grp_freeze_cnt[2] == 1);

	spdk_delay_us(GROUP_SNAP_TIMEOUT_US);
	poll_threads();

	CU_ASSERT(g_grp_done_called == 1);
	CU_ASSERT(g_grp_done_rc == -ETIMEDOUT);
	CU_ASSERT(strcmp(grp_events_joined(), "F0 F1 F2 S0 S1 S2 U0 U1 U2 ") == 0);
	CU_ASSERT(g_grp_freeze_cnt[0] == 0 && g_grp_freeze_cnt[1] == 0 && g_grp_freeze_cnt[2] == 0);
	CU_ASSERT(g_grp_entries[0].snap == NULL);
	CU_ASSERT(g_grp_entries[1].snap == NULL);
	CU_ASSERT(g_grp_entries[2].snap == NULL);

	/* The caller has its answer; scribble over its entries as an RPC would free them. */
	memset(g_grp_entries, 0xa5, sizeof(g_grp_entries));

	/* The stuck snapshot completes late: everything taken is garbage-collected. */
	SPDK_CU_ASSERT_FATAL(g_grp_deferred_cb != NULL);
	snap = _lvol_create(g_grp_deferred_lvol->lvol_store);
	snprintf(snap->name, sizeof(snap->name), "%s", "s1");
	g_grp_deferred_cb(g_grp_deferred_arg, snap, 0);
	poll_threads();

	CU_ASSERT(g_grp_done_called == 1);
	ev = grp_events_joined();
	CU_ASSERT(strcmp(ev, "F0 F1 F2 S0 S1 S2 U0 U1 U2 D0 D0 D0 ") == 0);

	memset(g_grp_entries, 0, sizeof(g_grp_entries));
	vbdev_lvs_destruct(lvs, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	grp_reset();
}

static void
ut_lvol_group_snapshot_rejects_empty_and_null(void)
{
	struct spdk_lvol *lvols[3];
	struct spdk_lvol_store *lvs;

	lvs = grp_setup(lvols);

	g_grp_done_called = 0;
	vbdev_lvol_create_snapshot_group(g_grp_entries, 0, grp_snapshot_done, NULL);
	CU_ASSERT(g_grp_done_called == 1);
	CU_ASSERT(g_grp_done_rc == -EINVAL);
	CU_ASSERT(g_grp_event_count == 0);

	vbdev_lvs_destruct(lvs, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	grp_reset();
}

static void
ut_lvol_snapshot(void)
{
	struct spdk_lvol_store *lvs;
	int sz = 10;
	int rc;
	struct spdk_lvol *lvol = NULL;

	ut_init_bdev(DEFAULT_BDEV_NAME, DEFAULT_BDEV_UUID);

	/* Lvol store is successfully created */
	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "lvs", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvserrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol_store != NULL);
	CU_ASSERT(g_lvol_store->bs_dev != NULL);
	lvs = g_lvol_store;

	/* Successful lvol create */
	g_lvolerrno = -1;
	rc = vbdev_lvol_create(lvs, "lvol", sz, false, LVOL_CLEAR_WITH_DEFAULT, 0, 0, vbdev_lvol_create_complete,
			       NULL);
	SPDK_CU_ASSERT_FATAL(rc == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol != NULL);
	CU_ASSERT(g_lvolerrno == 0);

	lvol = g_lvol;

	/* Successful snap create */
	vbdev_lvol_create_snapshot(lvol, "snap", vbdev_lvol_create_complete, NULL);
	SPDK_CU_ASSERT_FATAL(rc == 0);
	CU_ASSERT(g_lvol != NULL);
	CU_ASSERT(g_lvolerrno == 0);

	/* Successful lvol destroy */
	vbdev_lvol_destroy(g_lvol, lvol_store_op_complete, NULL, false);
	CU_ASSERT(g_lvol == NULL);

	/* Successful snap destroy */
	g_lvol = lvol;
	vbdev_lvol_destroy(g_lvol, lvol_store_op_complete, NULL, false);
	CU_ASSERT(g_lvol == NULL);

	/* Destroy lvol store */
	vbdev_lvs_destruct(lvs, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	CU_ASSERT(g_lvserrno == 0);
	CU_ASSERT(g_lvol_store == NULL);
}

static void
ut_lvol_clone(void)
{
	struct spdk_lvol_store *lvs;
	int sz = 10;
	int rc;
	struct spdk_lvol *lvol = NULL;
	struct spdk_lvol *snap = NULL;
	struct spdk_lvol *clone = NULL;

	ut_init_bdev(DEFAULT_BDEV_NAME, DEFAULT_BDEV_UUID);

	/* Lvol store is successfully created */
	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "lvs", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvserrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol_store != NULL);
	CU_ASSERT(g_lvol_store->bs_dev != NULL);
	lvs = g_lvol_store;

	/* Successful lvol create */
	g_lvolerrno = -1;
	rc = vbdev_lvol_create(lvs, "lvol", sz, false, LVOL_CLEAR_WITH_DEFAULT, 0, 0, vbdev_lvol_create_complete,
			       NULL);
	SPDK_CU_ASSERT_FATAL(rc == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol != NULL);
	CU_ASSERT(g_lvolerrno == 0);

	lvol = g_lvol;

	/* Successful snap create */
	vbdev_lvol_create_snapshot(lvol, "snap", vbdev_lvol_create_complete, NULL);
	SPDK_CU_ASSERT_FATAL(rc == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol != NULL);
	CU_ASSERT(g_lvolerrno == 0);

	snap = g_lvol;

	/* Successful clone create */
	vbdev_lvol_create_clone(snap, "clone", vbdev_lvol_create_complete, NULL);

	SPDK_CU_ASSERT_FATAL(rc == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol != NULL);
	CU_ASSERT(g_lvolerrno == 0);

	clone = g_lvol;

	/* Successful lvol destroy */
	g_lvol = lvol;
	vbdev_lvol_destroy(g_lvol, lvol_store_op_complete, NULL, false);
	CU_ASSERT(g_lvol == NULL);

	/* Successful clone destroy */
	g_lvol = clone;
	vbdev_lvol_destroy(g_lvol, lvol_store_op_complete, NULL, false);
	CU_ASSERT(g_lvol == NULL);

	/* Successful lvol destroy */
	g_lvol = snap;
	vbdev_lvol_destroy(g_lvol, lvol_store_op_complete, NULL, false);
	CU_ASSERT(g_lvol == NULL);

	/* Destroy lvol store */
	vbdev_lvs_destruct(lvs, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	CU_ASSERT(g_lvserrno == 0);
	CU_ASSERT(g_lvol_store == NULL);
}

static void
ut_lvol_hotremove(void)
{
	int rc = 0;

	ut_init_bdev(DEFAULT_BDEV_NAME, DEFAULT_BDEV_UUID);

	lvol_store_initialize_fail = false;
	lvol_store_initialize_cb_fail = false;
	lvol_already_opened = false;

	/* Lvol store is successfully created */
	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "lvs", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvserrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol_store != NULL);
	CU_ASSERT(g_lvol_store->bs_dev != NULL);

	/* Hot remove callback with NULL - stability check */
	vbdev_lvs_hotremove_cb(NULL);

	/* Hot remove lvs on bdev removal */
	vbdev_lvs_hotremove_cb(&g_bdev);
	ut_vbdev_lvs_settle();

	CU_ASSERT(g_lvol_store == NULL);
	CU_ASSERT(TAILQ_EMPTY(&g_spdk_lvol_pairs));

}

static void
ut_lvol_examine_config(void)
{
	ut_init_bdev(DEFAULT_BDEV_NAME, DEFAULT_BDEV_UUID);

	/* No esnap clone needs the bdev. */
	g_bdev_is_missing = false;
	g_examine_done = false;
	vbdev_lvs_examine_config(&g_bdev);
	CU_ASSERT(g_examine_done);

	g_bdev_is_missing = true;
	g_examine_done = false;
	vbdev_lvs_examine_config(&g_bdev);
	CU_ASSERT(g_examine_done);

	g_examine_done = false;
}

static void
ut_lvs_examine_check(bool success)
{
	struct lvol_store_bdev *lvs_bdev;

	/* Examine was finished regardless of result */
	CU_ASSERT(g_examine_done == true);
	g_examine_done = false;

	if (success) {
		SPDK_CU_ASSERT_FATAL(!TAILQ_EMPTY(&g_spdk_lvol_pairs));
		lvs_bdev = TAILQ_FIRST(&g_spdk_lvol_pairs);
		SPDK_CU_ASSERT_FATAL(lvs_bdev != NULL);
		g_lvol_store = lvs_bdev->lvs;
		SPDK_CU_ASSERT_FATAL(g_lvol_store != NULL);
		SPDK_CU_ASSERT_FATAL(g_lvol_store->blobstore != NULL);
		CU_ASSERT(g_lvol_store->blobstore->esnap_bs_dev_create != NULL);
		CU_ASSERT(g_lvol_store->bs_dev != NULL);
		CU_ASSERT(g_lvol_store->lvols_opened == spdk_min(g_num_lvols, g_registered_bdevs));
	} else {
		SPDK_CU_ASSERT_FATAL(TAILQ_EMPTY(&g_spdk_lvol_pairs));
		g_lvol_store = NULL;
	}
}

static void
ut_lvol_examine_disk(void)
{
	ut_init_bdev(DEFAULT_BDEV_NAME, DEFAULT_BDEV_UUID);

	/* Examine unsuccessfully - bdev already opened */
	g_lvserrno = -1;
	lvol_already_opened = true;
	vbdev_lvs_examine_disk(&g_bdev);
	ut_lvs_examine_check(false);

	/* Examine unsuccessfully - fail on lvol store */
	g_lvserrno = -1;
	lvol_already_opened = false;
	vbdev_lvs_examine_disk(&g_bdev);
	ut_lvs_examine_check(false);

	/*
	 * new_md_journal: examine no longer opens the lvols (spdk_lvol_open): the lvstore load
	 * already loaded them from the blobs the blobstore load opened, and examine only takes a
	 * reference and creates the bdevs. A failing / -ENOMEM lvol open during examine (upstream's
	 * "one lvol fails to load" and "retry on -ENOMEM" cases) cannot happen here anymore; lvol
	 * load failures are handled in the lvol library (lvol_ut).
	 */
	g_num_lvols = 1;

	/* Examine successfully */
	g_lvserrno = 0;
	g_lvolerrno = 0;
	g_registered_bdevs = 0;
	lvol_already_opened = false;
	vbdev_lvs_examine_disk(&g_bdev);
	ut_lvs_examine_check(true);
	CU_ASSERT(g_registered_bdevs != 0);
	SPDK_CU_ASSERT_FATAL(!TAILQ_EMPTY(&g_lvol_store->lvols));
	vbdev_lvs_destruct(g_lvol_store, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	CU_ASSERT(g_lvserrno == 0);

	/* Examine multiple lvols successfully */
	g_num_lvols = 4;
	g_registered_bdevs = 0;
	lvol_already_opened = false;
	vbdev_lvs_examine_disk(&g_bdev);
	ut_lvs_examine_check(true);
	CU_ASSERT(g_registered_bdevs == g_num_lvols);
	SPDK_CU_ASSERT_FATAL(!TAILQ_EMPTY(&g_lvol_store->lvols));
	vbdev_lvs_destruct(g_lvol_store, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	CU_ASSERT(g_lvserrno == 0);
}

static void
ut_lvol_rename(void)
{
	struct spdk_lvol_store *lvs;
	struct spdk_lvol *lvol;
	struct spdk_lvol *lvol2;
	int sz = 10;
	int rc;

	ut_init_bdev(DEFAULT_BDEV_NAME, DEFAULT_BDEV_UUID);

	/* Lvol store is successfully created */
	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "lvs", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvserrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol_store != NULL);
	CU_ASSERT(g_lvol_store->bs_dev != NULL);
	lvs = g_lvol_store;

	/* Successful lvols create */
	g_lvolerrno = -1;
	rc = vbdev_lvol_create(lvs, "lvol", sz, false, LVOL_CLEAR_WITH_DEFAULT, 0, 0, vbdev_lvol_create_complete,
			       NULL);
	SPDK_CU_ASSERT_FATAL(rc == 0);
	CU_ASSERT(g_lvol != NULL);
	CU_ASSERT(g_lvolerrno == 0);
	lvol = g_lvol;

	g_lvolerrno = -1;
	rc = vbdev_lvol_create(lvs, "lvol2", sz, false, LVOL_CLEAR_WITH_DEFAULT, 0, 0, vbdev_lvol_create_complete,
			       NULL);
	SPDK_CU_ASSERT_FATAL(rc == 0);
	CU_ASSERT(g_lvol != NULL);
	CU_ASSERT(g_lvolerrno == 0);
	lvol2 = g_lvol;

	/* Successful rename lvol */
	vbdev_lvol_rename(lvol, "new_lvol_name", vbdev_lvol_rename_complete, NULL);
	SPDK_CU_ASSERT_FATAL(g_lvolerrno == 0);
	CU_ASSERT_STRING_EQUAL(lvol->name, "new_lvol_name");

	/* Renaming lvol with name already existing */
	g_bdev_alias_already_exists = true;
	vbdev_lvol_rename(lvol2, "new_lvol_name", vbdev_lvol_rename_complete, NULL);
	g_bdev_alias_already_exists = false;
	SPDK_CU_ASSERT_FATAL(g_lvolerrno != 0);
	CU_ASSERT_STRING_NOT_EQUAL(lvol2->name, "new_lvol_name");

	/* Renaming lvol with it's own name */
	vbdev_lvol_rename(lvol, "new_lvol_name", vbdev_lvol_rename_complete, NULL);
	SPDK_CU_ASSERT_FATAL(g_lvolerrno == 0);
	CU_ASSERT_STRING_EQUAL(lvol->name, "new_lvol_name");

	/* Successful lvols destroy */
	vbdev_lvol_destroy(lvol, lvol_store_op_complete, NULL, false);
	CU_ASSERT(g_lvol == NULL);

	vbdev_lvol_destroy(lvol2, lvol_store_op_complete, NULL, false);
	CU_ASSERT(g_lvol == NULL);

	/* Destroy lvol store */
	vbdev_lvs_destruct(lvs, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	CU_ASSERT(g_lvserrno == 0);
	CU_ASSERT(g_lvol_store == NULL);
}

static void
ut_bdev_finish(void)
{
	struct spdk_lvol_store *lvs;
	struct spdk_lvol *lvol;
	struct spdk_lvol *lvol2;
	int sz = 10;
	int rc;

	ut_init_bdev(DEFAULT_BDEV_NAME, DEFAULT_BDEV_UUID);

	/* Scenario 1
	 * Test unload of lvs with no lvols during bdev finish. */

	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "lvs", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvserrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol_store != NULL);
	lvs = g_lvol_store;

	/* Start bdev finish */
	vbdev_lvs_fini_start();
	CU_ASSERT(g_shutdown_started == true);

	/* During shutdown, lvs with no lvols should be unloaded */
	CU_ASSERT(g_lvol_store == NULL);
	CU_ASSERT(TAILQ_EMPTY(&g_spdk_lvol_pairs));

	/* Revert module state back to normal */
	g_shutdown_started = false;
	lvol_already_opened = false;

	/* Scenario 2
	 * Test creating lvs with two lvols. Delete first lvol explicitly,
	 * then start bdev finish. This should unload the remaining lvol and
	 * lvol store. */

	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "lvs", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvserrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol_store != NULL);
	lvs = g_lvol_store;

	rc = vbdev_lvol_create(lvs, "lvol", sz, false, LVOL_CLEAR_WITH_DEFAULT, 0, 0,
			       vbdev_lvol_create_complete, NULL);
	SPDK_CU_ASSERT_FATAL(rc == 0);
	CU_ASSERT(g_lvol != NULL);
	CU_ASSERT(g_lvolerrno == 0);
	lvol = g_lvol;

	rc = vbdev_lvol_create(lvs, "lvol2", sz, false, LVOL_CLEAR_WITH_DEFAULT, 0, 0,
			       vbdev_lvol_create_complete, NULL);
	SPDK_CU_ASSERT_FATAL(rc == 0);
	CU_ASSERT(g_lvol != NULL);
	CU_ASSERT(g_lvolerrno == 0);
	lvol2 = g_lvol;

	/* Destroy explicitly first lvol */
	vbdev_lvol_destroy(lvol, lvol_store_op_complete, NULL, false);
	CU_ASSERT(g_lvol == NULL);
	CU_ASSERT(g_lvolerrno == 0);

	/* Start bdev finish and unregister remaining lvol */
	vbdev_lvs_fini_start();
	CU_ASSERT(g_shutdown_started == true);
	spdk_bdev_unregister(lvol2->bdev, _spdk_bdev_unregister_cb, NULL);

	/* During shutdown, removal of last lvol should unload lvs */
	CU_ASSERT(g_lvol_store == NULL);
	CU_ASSERT(TAILQ_EMPTY(&g_spdk_lvol_pairs));

	/* Revert module state back to normal */
	g_shutdown_started = false;
}

static void
ut_lvol_resize(void)
{
	struct spdk_lvol_store *lvs;
	struct spdk_lvol *lvol;
	int sz = 10;
	int rc = 0;

	ut_init_bdev(DEFAULT_BDEV_NAME, DEFAULT_BDEV_UUID);

	/* Lvol store is successfully created */
	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "lvs", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvserrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol_store != NULL);
	CU_ASSERT(g_lvol_store->bs_dev != NULL);
	lvs = g_lvol_store;

	/* Successful lvol create */
	g_lvolerrno = -1;
	rc = vbdev_lvol_create(lvs, "lvol", sz, false, LVOL_CLEAR_WITH_DEFAULT, 0, 0, vbdev_lvol_create_complete,
			       NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvolerrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol != NULL);
	lvol = g_lvol;

	/* Successful lvol resize */
	g_lvolerrno = -1;
	sz = 20 * g_cluster_size;
	vbdev_lvol_resize(lvol, sz, vbdev_lvol_resize_complete, NULL);
	CU_ASSERT(g_lvolerrno == 0);
	assert_blockcnt(g_lvol, sz);

	/* Resize with NULL lvol */
	vbdev_lvol_resize(NULL, 34 * g_cluster_size, vbdev_lvol_resize_complete, NULL);
	CU_ASSERT(g_lvolerrno != 0);
	assert_blockcnt(g_lvol, sz);

	/* Successful lvol destroy */
	vbdev_lvol_destroy(lvol, lvol_store_op_complete, NULL, false);
	CU_ASSERT(g_lvol == NULL);

	/* Destroy lvol store */
	vbdev_lvs_destruct(lvs, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	CU_ASSERT(g_lvserrno == 0);
	CU_ASSERT(g_lvol_store == NULL);
}

static void
ut_lvol_set_read_only(void)
{
	struct spdk_lvol_store *lvs;
	struct spdk_lvol *lvol;
	int sz = 10;
	int rc = 0;

	ut_init_bdev(DEFAULT_BDEV_NAME, DEFAULT_BDEV_UUID);

	/* Lvol store is successfully created */
	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "lvs", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvserrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol_store != NULL);
	CU_ASSERT(g_lvol_store->bs_dev != NULL);
	lvs = g_lvol_store;

	/* Successful lvol create */
	g_lvolerrno = -1;
	rc = vbdev_lvol_create(lvs, "lvol", sz, false, LVOL_CLEAR_WITH_DEFAULT, 0, 0, vbdev_lvol_create_complete,
			       NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvolerrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol != NULL);
	lvol = g_lvol;

	/* Successful set lvol as read only */
	g_lvolerrno = -1;
	vbdev_lvol_set_read_only(lvol, vbdev_lvol_set_read_only_complete, NULL);
	CU_ASSERT(g_lvolerrno == 0);

	/* Successful lvol destroy */
	vbdev_lvol_destroy(lvol, lvol_store_op_complete, NULL, false);
	CU_ASSERT(g_lvol == NULL);

	/* Destroy lvol store */
	vbdev_lvs_destruct(lvs, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	CU_ASSERT(g_lvserrno == 0);
	CU_ASSERT(g_lvol_store == NULL);
}

static void
ut_lvs_unload(void)
{
	int rc = 0;
	int sz = 10;
	struct spdk_lvol_store *lvs;

	ut_init_bdev(DEFAULT_BDEV_NAME, DEFAULT_BDEV_UUID);

	/* Lvol store is successfully created */
	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "lvs", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvserrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol_store != NULL);
	CU_ASSERT(g_lvol_store->bs_dev != NULL);

	lvs = g_lvol_store;
	g_lvol_store = NULL;

	spdk_uuid_generate(&lvs->uuid);

	/* Successfully create lvol, which should be destroyed with lvs later */
	g_lvolerrno = -1;
	rc = vbdev_lvol_create(lvs, "lvol", sz, false, LVOL_CLEAR_WITH_DEFAULT, 0, 0, vbdev_lvol_create_complete,
			       NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvolerrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol != NULL);

	/* Unload lvol store */
	vbdev_lvs_unload(lvs, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	CU_ASSERT(g_lvserrno == 0);
	CU_ASSERT(g_lvol_store == NULL);
	CU_ASSERT(g_lvol != NULL);
}

static void
ut_lvs_init(void)
{
	int rc = 0;
	struct spdk_lvol_store *lvs;

	ut_init_bdev(DEFAULT_BDEV_NAME, DEFAULT_BDEV_UUID);

	/* spdk_lvs_init() fails */
	lvol_store_initialize_fail = true;

	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "lvs", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	CU_ASSERT(rc != 0);
	CU_ASSERT(g_lvserrno == 0);
	CU_ASSERT(g_lvol_store == NULL);

	lvol_store_initialize_fail = false;

	/* spdk_lvs_init_cb() fails */
	lvol_store_initialize_cb_fail = true;

	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "lvs", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvserrno != 0);
	CU_ASSERT(g_lvol_store == NULL);

	lvol_store_initialize_cb_fail = false;

	/* Lvol store is successfully created */
	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "lvs", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvserrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol_store != NULL);
	CU_ASSERT(g_lvol_store->bs_dev != NULL);

	lvs = g_lvol_store;
	g_lvol_store = NULL;

	/* Bdev with lvol store already claimed */
	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "lvs", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	CU_ASSERT(rc != 0);
	CU_ASSERT(g_lvserrno == 0);
	CU_ASSERT(g_lvol_store == NULL);

	/* Destruct lvol store */
	vbdev_lvs_destruct(lvs, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	CU_ASSERT(g_lvserrno == 0);
	CU_ASSERT(g_lvol_store == NULL);
}

static void
ut_vbdev_lvol_get_io_channel(void)
{
	struct spdk_io_channel *ch;

	g_lvol = calloc(1, sizeof(struct spdk_lvol));
	SPDK_CU_ASSERT_FATAL(g_lvol != NULL);

	ch = vbdev_lvol_get_io_channel(g_lvol);
	CU_ASSERT(ch == g_ch);

	free(g_lvol);
}

static void
ut_vbdev_lvol_io_type_supported(void)
{
	struct spdk_lvol *lvol;
	bool ret;

	lvol = calloc(1, sizeof(struct spdk_lvol));
	SPDK_CU_ASSERT_FATAL(lvol != NULL);

	g_blob_is_read_only = false;

	/* Supported types */
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_READ);
	CU_ASSERT(ret == true);
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_WRITE);
	CU_ASSERT(ret == true);
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_RESET);
	CU_ASSERT(ret == true);
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_UNMAP);
	CU_ASSERT(ret == true);
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_WRITE_ZEROES);
	CU_ASSERT(ret == true);
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_SEEK_DATA);
	CU_ASSERT(ret == true);
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_SEEK_HOLE);
	CU_ASSERT(ret == true);

	/* Unsupported types */
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_FLUSH);
	CU_ASSERT(ret == false);
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_NVME_ADMIN);
	CU_ASSERT(ret == false);
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_NVME_IO);
	CU_ASSERT(ret == false);

	g_blob_is_read_only = true;

	/* Supported types */
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_READ);
	CU_ASSERT(ret == true);
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_RESET);
	CU_ASSERT(ret == true);
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_SEEK_DATA);
	CU_ASSERT(ret == true);
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_SEEK_HOLE);
	CU_ASSERT(ret == true);

	/* Unsupported types */
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_WRITE);
	CU_ASSERT(ret == false);
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_UNMAP);
	CU_ASSERT(ret == false);
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_WRITE_ZEROES);
	CU_ASSERT(ret == false);
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_FLUSH);
	CU_ASSERT(ret == false);
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_NVME_ADMIN);
	CU_ASSERT(ret == false);
	ret = vbdev_lvol_io_type_supported(lvol, SPDK_BDEV_IO_TYPE_NVME_IO);
	CU_ASSERT(ret == false);

	free(lvol);
}

static void
ut_lvol_read_write(void)
{
	/* lvol_op_comp dereferences lvol->lvol_store (IO accounting, leader
	 * state), so an lvol without a store segfaults the whole suite before
	 * any later test runs -- which is how this file stood on R26.3,
	 * verified 2026-08-24 by rebuilding it at ce876a169 with no local
	 * changes. Give the lvol the store it always has in practice. */
	static struct spdk_lvol_store rw_lvs;

	g_io = calloc(1, sizeof(struct spdk_bdev_io) + vbdev_lvs_get_ctx_size());
	SPDK_CU_ASSERT_FATAL(g_io != NULL);
	g_lvol = calloc(1, sizeof(struct spdk_lvol));
	SPDK_CU_ASSERT_FATAL(g_lvol != NULL);

	memset(&rw_lvs, 0, sizeof(rw_lvs));
	rw_lvs.leader = true;
	g_lvol->lvol_store = &rw_lvs;

	g_io->bdev = &g_bdev;
	g_io->bdev->ctxt = g_lvol;
	g_io->u.bdev.offset_blocks = 20;
	g_io->u.bdev.num_blocks = 20;

	lvol_read(g_ch, g_io);
	CU_ASSERT(g_io->internal.status == SPDK_BDEV_IO_STATUS_SUCCESS);

	lvol_write(g_lvol, g_ch, g_io);
	CU_ASSERT(g_io->internal.status == SPDK_BDEV_IO_STATUS_SUCCESS);

	g_ext_api_called = false;
	lvol_read(g_ch, g_io);
	CU_ASSERT(g_io->internal.status == SPDK_BDEV_IO_STATUS_SUCCESS);
	CU_ASSERT(g_ext_api_called == true);
	g_ext_api_called = false;

	lvol_write(g_lvol, g_ch, g_io);
	CU_ASSERT(g_io->internal.status == SPDK_BDEV_IO_STATUS_SUCCESS);
	CU_ASSERT(g_ext_api_called == true);
	g_ext_api_called = false;

	free(g_io);
	free(g_lvol);
}

static int g_done_sct_ns = -1, g_done_sc_ns = -1;
static void ut_capture_nvme_status(void);

/* A full device is a write error for the host, never a lost leader (bed bf26
 * 2026-11-17): -ENOSPC completes with NVMe Capacity Exceeded and leaves the
 * lvstore's failed-IO queue (freeze, port block, leadership drop) untouched. */
static void
ut_lvol_nospace_is_a_write_error_not_a_failover(void)
{
	static struct spdk_lvol_store ns_lvs;

	g_io = calloc(1, sizeof(struct spdk_bdev_io) + vbdev_lvs_get_ctx_size());
	SPDK_CU_ASSERT_FATAL(g_io != NULL);
	g_lvol = calloc(1, sizeof(struct spdk_lvol));
	SPDK_CU_ASSERT_FATAL(g_lvol != NULL);
	memset(&ns_lvs, 0, sizeof(ns_lvs));
	ns_lvs.leader = true;
	g_lvol->lvol_store = &ns_lvs;
	g_io->bdev = &g_bdev;
	g_io->bdev->ctxt = g_lvol;
	g_io->type = SPDK_BDEV_IO_TYPE_WRITE;
	g_io->u.bdev.offset_blocks = 20;
	g_io->u.bdev.num_blocks = 8;
	g_io->internal.status = SPDK_BDEV_IO_STATUS_PENDING;
	g_lvs_queued_failed_io_calls = 0;

	lvol_op_comp(g_io, -ENOSPC);
	ut_capture_nvme_status();
	CU_ASSERT(g_done_sct_ns == SPDK_NVME_SCT_GENERIC);
	CU_ASSERT(g_done_sc_ns == SPDK_NVME_SC_CAPACITY_EXCEEDED);
	CU_ASSERT(g_io->internal.status == SPDK_BDEV_IO_STATUS_PENDING);
	CU_ASSERT(ns_lvs.queue_failed_rsp == false);
	CU_ASSERT(ns_lvs.leader == true);
	/* no freeze, no port block, no leadership drop */
	CU_ASSERT(g_lvs_queued_failed_io_calls == 0);

	/* Any other error keeps today's behaviour: a generic failure, and the
	 * failed-IO path (freeze, port block, step-down) runs. */
	lvol_op_comp(g_io, -EIO);
	CU_ASSERT(g_io->internal.status == SPDK_BDEV_IO_STATUS_FAILED);
	CU_ASSERT(g_lvs_queued_failed_io_calls == 1);

	free(g_io);
	free(g_lvol);
}

static void
ut_vbdev_lvol_submit_request(void)
{
	struct spdk_lvol request_lvol = {};
	/* Same NULL-store crash as ut_lvol_read_write: the submit path reads
	 * lvol->lvol_store->node_role before anything else. Leader, so the
	 * request follows the normal (non-promotion) path. */
	struct spdk_lvol_store request_lvs = {};

	request_lvs.leader = true;
	request_lvol.lvol_store = &request_lvs;

	g_io = calloc(1, sizeof(struct spdk_bdev_io));
	SPDK_CU_ASSERT_FATAL(g_io != NULL);
	g_io->bdev = &g_bdev;

	g_io->type = SPDK_BDEV_IO_TYPE_READ;
	g_bdev.ctxt = &request_lvol;
	vbdev_lvol_submit_request(g_ch, g_io);

	free(g_io);
}

static void
ut_lvs_rename(void)
{
	int rc = 0;
	int sz = 10;
	struct spdk_lvol_store *lvs;

	ut_init_bdev(DEFAULT_BDEV_NAME, DEFAULT_BDEV_UUID);

	/* Lvol store is successfully created */
	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "old_lvs_name", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvserrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol_store != NULL);
	CU_ASSERT(g_lvol_store->bs_dev != NULL);

	lvs = g_lvol_store;
	g_lvol_store = NULL;

	/* Successfully create lvol, which should be destroyed with lvs later */
	g_lvolerrno = -1;
	rc = vbdev_lvol_create(lvs, "lvol", sz, false, LVOL_CLEAR_WITH_DEFAULT, 0, 0, vbdev_lvol_create_complete,
			       NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvolerrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol != NULL);

	/* Trying to rename lvs with lvols created */
	vbdev_lvs_rename(lvs, "new_lvs_name", lvol_store_op_complete, NULL);
	CU_ASSERT(g_lvserrno == 0);
	CU_ASSERT_STRING_EQUAL(lvs->name, "new_lvs_name");
	CU_ASSERT_STRING_EQUAL(TAILQ_FIRST(&g_lvol->bdev->aliases)->alias.name, "new_lvs_name/lvol");

	/* Trying to rename lvs with name already used by another lvs */
	/* This is a bdev_lvol test, so g_lvs_with_name_already_exists simulates
	 * existing lvs with name 'another_new_lvs_name' and this name in fact is not compared */
	g_lvs_with_name_already_exists = true;
	vbdev_lvs_rename(lvs, "another_new_lvs_name", lvol_store_op_complete, NULL);
	CU_ASSERT(g_lvserrno == -EEXIST);
	CU_ASSERT_STRING_EQUAL(lvs->name, "new_lvs_name");
	CU_ASSERT_STRING_EQUAL(TAILQ_FIRST(&g_lvol->bdev->aliases)->alias.name, "new_lvs_name/lvol");
	g_lvs_with_name_already_exists = false;

	/* Unload lvol store */
	g_lvol_store = lvs;
	vbdev_lvs_destruct(g_lvol_store, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	CU_ASSERT(g_lvserrno == 0);
	CU_ASSERT(g_lvol_store == NULL);
}

static void
ut_lvol_seek(void)
{
	g_io = calloc(1, sizeof(struct spdk_bdev_io) + vbdev_lvs_get_ctx_size());
	SPDK_CU_ASSERT_FATAL(g_io != NULL);
	g_lvol = calloc(1, sizeof(struct spdk_lvol));
	SPDK_CU_ASSERT_FATAL(g_lvol != NULL);
	/* new_md_journal: seek completes the lvstore's in-flight IO accounting (current_io_t) */
	g_lvol->lvol_store = calloc(1, sizeof(struct spdk_lvol_store));
	SPDK_CU_ASSERT_FATAL(g_lvol->lvol_store != NULL);

	g_io->bdev = &g_bdev;
	g_io->bdev->ctxt = g_lvol;

	/* Data found */
	g_io->u.bdev.offset_blocks = 10;
	lvol_seek_data(g_lvol, g_io);
	CU_ASSERT(g_io->internal.status == SPDK_BDEV_IO_STATUS_SUCCESS);
	CU_ASSERT(g_io->u.bdev.seek.offset == g_blob_allocated_io_unit_offset);

	/* Data not found */
	g_io->u.bdev.offset_blocks = 30;
	lvol_seek_data(g_lvol, g_io);
	CU_ASSERT(g_io->internal.status == SPDK_BDEV_IO_STATUS_SUCCESS);
	CU_ASSERT(g_io->u.bdev.seek.offset == UINT64_MAX);

	/* Hole found */
	g_io->u.bdev.offset_blocks = 10;
	lvol_seek_hole(g_lvol, g_io);
	CU_ASSERT(g_io->internal.status == SPDK_BDEV_IO_STATUS_SUCCESS);
	CU_ASSERT(g_io->u.bdev.seek.offset == 10);

	/* Hole not found */
	g_io->u.bdev.offset_blocks = 30;
	lvol_seek_hole(g_lvol, g_io);
	CU_ASSERT(g_io->internal.status == SPDK_BDEV_IO_STATUS_SUCCESS);
	CU_ASSERT(g_io->u.bdev.seek.offset == UINT64_MAX);

	free(g_io);
	free(g_lvol->lvol_store);
	free(g_lvol);
}

static void
ut_esnap_dev_create(void)
{
	struct spdk_lvol_store lvs = { 0 };
	struct spdk_lvol lvol = { 0 };
	struct spdk_blob blob = { 0 };
	const char uuid_str[SPDK_UUID_STRING_LEN] = "a27fd8fe-d4b9-431e-a044-271016228ce4";
	char bad_uuid_str[SPDK_UUID_STRING_LEN] = "a27fd8fe-d4b9-431e-a044-271016228ce4";
	char *unterminated;
	size_t len;
	struct spdk_bs_dev *bs_dev = NULL;
	int rc;

	ut_init_bdev("bdev0", uuid_str);

	/* NULL esnap_id */
	rc = vbdev_lvol_esnap_dev_create(&lvs, &lvol, &blob, NULL, 0, &bs_dev);
	CU_ASSERT(rc == -EINVAL);
	CU_ASSERT(bs_dev == NULL);

	/* Unterminated UUID: asan should catch reads past end of allocated buffer. */
	len = strlen(uuid_str);
	unterminated = calloc(1, len);
	SPDK_CU_ASSERT_FATAL(unterminated != NULL);
	memcpy(unterminated, uuid_str, len);
	rc = vbdev_lvol_esnap_dev_create(&lvs, &lvol, &blob, unterminated, len, &bs_dev);
	CU_ASSERT(rc == -EINVAL);
	CU_ASSERT(bs_dev == NULL);

	/* Invalid UUID but the right length is invalid */
	bad_uuid_str[2] = 'z';
	rc = vbdev_lvol_esnap_dev_create(&lvs, &lvol, &blob, bad_uuid_str, sizeof(uuid_str),
					 &bs_dev);
	CU_ASSERT(rc == -EINVAL);
	CU_ASSERT(bs_dev == NULL);

	/* Bdev not found */
	bad_uuid_str[2] = 'c';
	MOCK_SET(spdk_lvol_is_degraded, true);
	rc = vbdev_lvol_esnap_dev_create(&lvs, &lvol, &blob, bad_uuid_str, sizeof(uuid_str), &bs_dev);
	CU_ASSERT(rc == 0);
	SPDK_CU_ASSERT_FATAL(bs_dev != NULL);
	CU_ASSERT(bs_dev->destroy == bs_dev_degraded_destroy);
	bs_dev->destroy(bs_dev);

	/* Cannot get a claim */
	/* TODO: This suggests we need a way to wait for a claim to be available. */
	lvol_already_opened = true;
	MOCK_SET(spdk_lvol_is_degraded, true);
	rc = vbdev_lvol_esnap_dev_create(&lvs, &lvol, &blob, uuid_str, sizeof(uuid_str), &bs_dev);
	CU_ASSERT(rc == 0);
	SPDK_CU_ASSERT_FATAL(bs_dev != NULL);
	CU_ASSERT(bs_dev->destroy == bs_dev_degraded_destroy);
	bs_dev->destroy(bs_dev);

	/* Happy path */
	lvol_already_opened = false;
	MOCK_SET(spdk_lvol_is_degraded, false);
	rc = vbdev_lvol_esnap_dev_create(&lvs, &lvol, &blob, uuid_str, sizeof(uuid_str), &bs_dev);
	CU_ASSERT(rc == 0);
	SPDK_CU_ASSERT_FATAL(bs_dev != NULL);
	CU_ASSERT(bs_dev->destroy == ut_bs_dev_destroy);
	bs_dev->destroy(bs_dev);

	lvol_already_opened = false;
	free(unterminated);
	MOCK_CLEAR(spdk_lvol_is_degraded);
}

static void
ut_lvol_esnap_clone_bad_args(void)
{
	struct spdk_lvol_store *lvs;
	const char *esnap_uuid = "255f4236-9427-42d0-a9d1-aa17f37dd8db";
	const char *other_uuid = "255f4236-9427-42d0-a9f1-aa17f37dd8db";
	char *esnap_name = "esnap1";
	int rc;

	ut_init_bdev(DEFAULT_BDEV_NAME, DEFAULT_BDEV_UUID);

	/* Lvol store is successfully created */
	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "lvs", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvserrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol_store != NULL);
	CU_ASSERT(g_lvol_store->bs_dev != NULL);
	lvs = g_lvol_store;

	rc = spdk_uuid_parse(&g_bdev.uuid, esnap_uuid);
	CU_ASSERT(rc == 0);
	g_bdev.name = esnap_name;
	g_bdev.blocklen = 512;
	SPDK_CU_ASSERT_FATAL(SPDK_BS_PAGE_SIZE % g_bdev.blocklen == 0);
	g_bdev.blockcnt = 8192;

	/* Error when lvs is NULL */
	g_lvolerrno = 0xbad;
	vbdev_lvol_create_bdev_clone(esnap_uuid, NULL, "clone1", vbdev_lvol_create_complete, NULL);
	CU_ASSERT(g_lvolerrno == -EINVAL);

	/* Error when the bdev does not exist */
	g_lvolerrno = 0xbad;
	vbdev_lvol_create_bdev_clone(other_uuid, lvs, "clone1", vbdev_lvol_create_complete, NULL);
	CU_ASSERT(g_lvolerrno == -ENODEV);

	/* Success when creating by bdev UUID */
	g_lvolerrno = 0xbad;
	vbdev_lvol_create_bdev_clone(esnap_uuid, lvs, "clone1", vbdev_lvol_create_complete, NULL);
	CU_ASSERT(g_lvolerrno == 0);

	/* Success when creating by bdev name */
	g_lvolerrno = 0xbad;
	vbdev_lvol_create_bdev_clone(esnap_name, lvs, "clone2", vbdev_lvol_create_complete, NULL);
	CU_ASSERT(g_lvolerrno == 0);

	g_lvol_store = lvs;
	vbdev_lvs_destruct(g_lvol_store, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	CU_ASSERT(g_lvserrno == 0);
	CU_ASSERT(g_lvol_store == NULL);
}

static void
ut_lvol_shallow_copy(void)
{
	struct spdk_lvol_store *lvs;
	int sz = 10;
	int rc;

	ut_init_bdev(DEFAULT_BDEV_NAME, DEFAULT_BDEV_UUID);

	/* Lvol store is successfully created */
	rc = vbdev_lvs_create(DEFAULT_BDEV_NAME, "lvs", 0, LVS_CLEAR_WITH_UNMAP, 0,
			      lvol_store_op_with_handle_complete, NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvserrno == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol_store != NULL);
	CU_ASSERT(g_lvol_store->bs_dev != NULL);
	lvs = g_lvol_store;

	/* Successful lvol create */
	g_lvolerrno = -1;
	rc = vbdev_lvol_create(lvs, "lvol_sc", sz, false, LVOL_CLEAR_WITH_DEFAULT, 0, 0,
			       vbdev_lvol_create_complete,
			       NULL);
	SPDK_CU_ASSERT_FATAL(rc == 0);
	SPDK_CU_ASSERT_FATAL(g_lvol != NULL);
	CU_ASSERT(g_lvolerrno == 0);

	/* Shallow copy error with NULL lvol */
	rc = vbdev_lvol_shallow_copy(NULL, "", NULL, NULL, vbdev_lvol_shallow_copy_complete, NULL);
	CU_ASSERT(rc == -EINVAL);

	/* Shallow copy error with NULL bdev name */
	rc = vbdev_lvol_shallow_copy(g_lvol, NULL, NULL, NULL, vbdev_lvol_shallow_copy_complete, NULL);
	CU_ASSERT(rc == -EINVAL);

	/* Successful shallow copy */
	g_lvolerrno = -1;
	lvol_already_opened = false;
	rc = vbdev_lvol_shallow_copy(g_lvol, DEFAULT_BDEV_NAME, NULL, NULL,
				     vbdev_lvol_shallow_copy_complete, NULL);
	CU_ASSERT(rc == 0);
	CU_ASSERT(g_lvolerrno == 0);

	/* Successful lvol destroy */
	vbdev_lvol_destroy(g_lvol, lvol_store_op_complete, NULL, false);
	CU_ASSERT(g_lvol == NULL);

	/* Destroy lvol store */
	vbdev_lvs_destruct(lvs, lvol_store_op_complete, NULL);
	ut_vbdev_lvs_settle();
	CU_ASSERT(g_lvserrno == 0);
	CU_ASSERT(g_lvol_store == NULL);
}

static void
ut_lvol_set_external_parent(void)
{
	struct spdk_lvol_store lvs = { 0 };
	struct spdk_lvol lvol = { 0 };
	const char *esnap_uuid = "255f4236-9427-42d0-a9d1-aa17f37dd8db";
	const char *other_uuid = "255f4236-9427-42d0-a9f1-aa17f37dd8db";
	char *esnap_name = "esnap1";

	lvol.lvol_store = &lvs;

	ut_init_bdev(esnap_name, esnap_uuid);
	g_bdev.blocklen = 512;
	g_bdev.blockcnt = 8192;

	/* Error when the bdev does not exist */
	g_lvolerrno = 0xbad;
	vbdev_lvol_set_external_parent(&lvol, other_uuid, vbdev_lvol_op_complete, NULL);
	CU_ASSERT(g_lvolerrno == -ENODEV);

	/* Success when setting parent by bdev UUID */
	g_lvolerrno = 0xbad;
	vbdev_lvol_set_external_parent(&lvol, esnap_uuid, vbdev_lvol_op_complete, NULL);
	CU_ASSERT(g_lvolerrno == 0);

	/* Success when setting parent by bdev name */
	g_lvolerrno = 0xbad;
	vbdev_lvol_set_external_parent(&lvol, esnap_name, vbdev_lvol_op_complete, NULL);
	CU_ASSERT(g_lvolerrno == 0);
}

/*
 * The reservation store: a recording blob xattr, a sync that succeeds, and the
 * refresh function lib/lvol would call.
 */
static uint8_t g_resv_xattr[256];
static size_t g_resv_xattr_len;
static bool g_resv_xattr_set;
static int g_resv_sync_calls;
static spdk_lvs_refresh_cb g_lvs_refresh_fn;

int
spdk_blob_set_xattr(struct spdk_blob *blob, const char *name, const void *value, uint16_t value_len)
{
	SPDK_CU_ASSERT_FATAL(value_len <= sizeof(g_resv_xattr));
	CU_ASSERT(strcmp(name, VBDEV_LVOL_RESV_XATTR) == 0);
	memcpy(g_resv_xattr, value, value_len);
	g_resv_xattr_len = value_len;
	g_resv_xattr_set = true;
	return 0;
}

/* The result of the next sync; every later one succeeds */
static int g_resv_sync_next_rc;

void
spdk_blob_sync_md(struct spdk_blob *blob, bool md_drain, spdk_blob_op_complete cb_fn, void *cb_arg)
{
	int rc = g_resv_sync_next_rc;

	g_resv_sync_next_rc = 0;
	g_resv_sync_calls++;
	cb_fn(cb_arg, rc);
}

int
spdk_blob_remove_xattr(struct spdk_blob *blob, const char *name)
{
	CU_ASSERT(strcmp(name, VBDEV_LVOL_RESV_XATTR) == 0);
	if (!g_resv_xattr_set) {
		return -ENOENT;
	}
	g_resv_xattr_set = false;
	g_resv_xattr_len = 0;
	return 0;
}

int
spdk_blob_get_xattr_value(struct spdk_blob *blob, const char *name, const void **value,
			  size_t *value_len)
{
	if (!g_resv_xattr_set || strcmp(name, VBDEV_LVOL_RESV_XATTR) != 0) {
		return -ENOENT;
	}
	*value = g_resv_xattr;
	*value_len = g_resv_xattr_len;
	return 0;
}

void
spdk_lvs_set_refresh_cb(spdk_lvs_refresh_cb cb_fn, void *ctx)
{
	g_lvs_refresh_fn = cb_fn;
}

static spdk_lvs_hub_close_cb g_lvs_hub_close_fn;

void
spdk_lvs_set_hub_close_cb(spdk_lvs_hub_close_cb cb_fn, void *ctx)
{
	g_lvs_hub_close_fn = cb_fn;
}

static int g_resv_put_rc;
static int g_resv_put_calls;
static struct spdk_bdev *g_resv_changed_bdev;
static int g_resv_changed_calls;

static void
ut_resv_put_done(void *cb_arg, int rc)
{
	g_resv_put_rc = rc;
	g_resv_put_calls++;
}

static void
ut_resv_changed(struct spdk_bdev *bdev, void *ctx)
{
	g_resv_changed_bdev = bdev;
	g_resv_changed_calls++;
}

static void
ut_lvol_resv_store(void)
{
	struct spdk_lvol_store lvs = {};
	struct spdk_lvol lvol = {};
	struct spdk_bdev bdev = {}, other = {};
	uint8_t out[16];
	size_t len;

	g_resv_xattr_set = false;
	g_resv_sync_calls = 0;
	g_resv_put_calls = 0;
	g_resv_changed_calls = 0;

	TAILQ_INIT(&lvs.lvols);
	lvs.thread = spdk_get_thread();
	lvol.lvol_store = &lvs;
	lvol.blob_id = 7;
	lvol.blob = (struct spdk_blob *)0x1;
	lvol.bdev = &bdev;
	TAILQ_INSERT_TAIL(&lvs.lvols, &lvol, link);
	bdev.module = &g_lvol_if;
	bdev.ctxt = &lvol;
	other.module = NULL;

	/* Module init hooks the refresh into lib/lvol */
	CU_ASSERT(vbdev_lvs_init() == 0);
	CU_ASSERT(g_lvs_refresh_fn == vbdev_lvol_on_lvs_refresh);

	CU_ASSERT(vbdev_lvol_is_lvol_bdev(&bdev));
	CU_ASSERT(!vbdev_lvol_is_lvol_bdev(&other));
	len = sizeof(out);
	CU_ASSERT(vbdev_lvol_resv_get(&other, out, &len) == -ENODEV);
	len = sizeof(out);
	CU_ASSERT(vbdev_lvol_resv_get(&bdev, out, &len) == -ENOENT);

	/* A non-leader may not write the metadata */
	lvol.leader = false;
	vbdev_lvol_resv_put(&bdev, "state-1", 7, ut_resv_put_done, NULL);
	poll_threads();
	CU_ASSERT(g_resv_put_calls == 1);
	CU_ASSERT(g_resv_put_rc == -EPERM);
	CU_ASSERT(!g_resv_xattr_set);
	CU_ASSERT(g_resv_sync_calls == 0);

	/* The leader writes and syncs, and the copy follows */
	lvol.leader = true;
	vbdev_lvol_resv_put(&bdev, "state-1", 7, ut_resv_put_done, NULL);
	poll_threads();
	CU_ASSERT(g_resv_put_calls == 2);
	CU_ASSERT(g_resv_put_rc == 0);
	CU_ASSERT(g_resv_sync_calls == 1);
	CU_ASSERT(g_resv_xattr_len == 7 && memcmp(g_resv_xattr, "state-1", 7) == 0);
	len = sizeof(out);
	CU_ASSERT(vbdev_lvol_resv_get(&bdev, out, &len) == 0);
	CU_ASSERT(len == 7 && memcmp(out, "state-1", 7) == 0);
	len = 3;
	CU_ASSERT(vbdev_lvol_resv_get(&bdev, out, &len) == -ENOBUFS);
	CU_ASSERT(len == 7);

	/* Another node wrote; this one rereads on a refresh and says so */
	memcpy(g_resv_xattr, "state-two", 9);
	g_resv_xattr_len = 9;
	vbdev_lvol_set_resv_changed_cb(ut_resv_changed, NULL);
	g_lvs_refresh_fn(&lvs, NULL, NULL);
	poll_threads();
	CU_ASSERT(g_resv_changed_calls == 1);
	CU_ASSERT(g_resv_changed_bdev == &bdev);
	len = sizeof(out);
	CU_ASSERT(vbdev_lvol_resv_get(&bdev, out, &len) == 0);
	CU_ASSERT(len == 9 && memcmp(out, "state-two", 9) == 0);

	/* A refresh of one lvol by its blob */
	g_lvs_refresh_fn(&lvs, &lvol, NULL);
	poll_threads();
	CU_ASSERT(g_resv_changed_calls == 2);

	vbdev_lvol_set_resv_changed_cb(NULL, NULL);
	free(lvol.resv_cache);
	lvol.resv_cache = NULL;
	/* The poller module init started: a thread with a poller never exits, and a
	 * run of this test alone would never end */
	spdk_poller_unregister(&g_resv_sync_poller);
	poll_threads();
}

/* Reservation state over the hub connection */
struct ut_hub_cmd {
	struct spdk_nvme_cmd	cmd;
	void			*buf;
	size_t			nbytes;
	spdk_bdev_io_completion_cb cb;
	void			*cb_arg;
};
static struct ut_hub_cmd g_hub_cmds[8];
static int g_hub_ncmds;
static struct spdk_bdev_io g_hub_io;
static uint32_t g_hub_io_cdw0;
static int g_hub_io_sct, g_hub_io_sc;

int
spdk_bdev_nvme_io_passthru(struct spdk_bdev_desc *desc, struct spdk_io_channel *ch,
			   const struct spdk_nvme_cmd *cmd, void *buf, size_t nbytes,
			   spdk_bdev_io_completion_cb cb, void *cb_arg)
{
	struct ut_hub_cmd *c;

	SPDK_CU_ASSERT_FATAL(g_hub_ncmds < (int)SPDK_COUNTOF(g_hub_cmds));
	c = &g_hub_cmds[g_hub_ncmds++];
	c->cmd = *cmd;
	c->buf = buf;
	c->nbytes = nbytes;
	c->cb = cb;
	c->cb_arg = cb_arg;
	return 0;
}

void
spdk_bdev_io_get_nvme_status(const struct spdk_bdev_io *bdev_io, uint32_t *cdw0, int *sct, int *sc)
{
	*cdw0 = g_hub_io_cdw0;
	*sct = g_hub_io_sct;
	*sc = g_hub_io_sc;
}

static uint32_t g_done_cdw0;
static int g_done_sct = -1, g_done_sc = -1;
static int g_done_calls;

void
spdk_bdev_io_complete_nvme_status(struct spdk_bdev_io *bdev_io, uint32_t cdw0, int sct, int sc)
{
	g_done_cdw0 = cdw0;
	g_done_sct = sct;
	g_done_sc = sc;
	g_done_calls++;
}

static void
ut_capture_nvme_status(void)
{
	g_done_sct_ns = g_done_sct;
	g_done_sc_ns = g_done_sc;
}

/* A secondary whose redirected IO comes back from the leader with Capacity
 * Exceeded passes that to its host as-is: no failover, no resend. */
static void
ut_lvol_redirected_nospace_completes_without_failover(void)
{
	static struct spdk_lvol_store rd_lvs;
	struct spdk_bdev_io *orig;
	struct spdk_lvol *lvol;
	struct vbdev_lvol_io *io_ctx;
	struct ctx_redirect_req *ctx;
	int calls_before;

	orig = calloc(1, sizeof(struct spdk_bdev_io) + vbdev_lvs_get_ctx_size());
	SPDK_CU_ASSERT_FATAL(orig != NULL);
	lvol = calloc(1, sizeof(struct spdk_lvol));
	SPDK_CU_ASSERT_FATAL(lvol != NULL);
	memset(&rd_lvs, 0, sizeof(rd_lvs));
	lvol->lvol_store = &rd_lvs;
	rd_lvs.hub_dev.redirected_io_count = 1;
	orig->bdev = &g_bdev;
	orig->bdev->ctxt = lvol;
	orig->internal.status = SPDK_BDEV_IO_STATUS_PENDING;
	io_ctx = (struct vbdev_lvol_io *)orig->driver_ctx;
	io_ctx->redirect_in_progress = true;
	ctx = calloc(1, sizeof(*ctx));
	SPDK_CU_ASSERT_FATAL(ctx != NULL);
	ctx->bdev_io = orig;
	ctx->ch = g_ch;

	g_hub_io_sct = SPDK_NVME_SCT_GENERIC;
	g_hub_io_sc = SPDK_NVME_SC_CAPACITY_EXCEEDED;
	calls_before = g_done_calls;
	_pt_complete_io(&g_hub_io, false, ctx);
	CU_ASSERT(g_done_calls == calls_before + 1);
	CU_ASSERT(g_done_sct == SPDK_NVME_SCT_GENERIC);
	CU_ASSERT(g_done_sc == SPDK_NVME_SC_CAPACITY_EXCEEDED);
	CU_ASSERT(io_ctx->redirect_in_progress == false);
	CU_ASSERT(rd_lvs.hub_dev.redirected_io_count == 0);
	CU_ASSERT(orig->internal.status == SPDK_BDEV_IO_STATUS_PENDING); /* not resubmitted */

	g_hub_io_sct = 0;
	g_hub_io_sc = 0;
	free(orig);
	free(lvol);
}

/* Answer the oldest outstanding hub command, copying data into its buffer */
static struct spdk_nvme_cmd
ut_hub_answer(uint32_t cdw0, int sct, int sc, const void *data, size_t len)
{
	struct ut_hub_cmd c;

	SPDK_CU_ASSERT_FATAL(g_hub_ncmds > 0);
	c = g_hub_cmds[0];
	memmove(&g_hub_cmds[0], &g_hub_cmds[1], sizeof(g_hub_cmds[0]) * (g_hub_ncmds - 1));
	g_hub_ncmds--;
	if (data != NULL) {
		SPDK_CU_ASSERT_FATAL(len <= c.nbytes);
		memcpy(c.buf, data, len);
	}
	g_hub_io_cdw0 = cdw0;
	g_hub_io_sct = sct;
	g_hub_io_sc = sc;
	c.cb(&g_hub_io, sct == SPDK_NVME_SCT_GENERIC && sc == SPDK_NVME_SC_SUCCESS, c.cb_arg);
	poll_threads();
	return c.cmd;
}

/* A 32-byte encoded state with no registrants, the given generation and key */
static size_t
ut_resv_enc(uint8_t *buf, uint64_t generation, uint64_t crkey)
{
	memset(buf, 0, 32);
	memcpy(buf, "SBRV", 4);
	buf[4] = 1;
	buf[7] = 0xff;	/* no holder, as lib/nvmf encodes it */
	to_le64(&buf[16], generation);
	to_le64(&buf[24], crkey);
	return 32;
}

static uint64_t
ut_cached_generation(struct spdk_bdev *bdev)
{
	uint8_t out[64];
	size_t len = sizeof(out);

	if (vbdev_lvol_resv_get(bdev, out, &len) != 0 || len < 32) {
		return UINT64_MAX;
	}
	return from_le64(&out[16]);
}

struct ut_resv_node {
	struct spdk_lvol_store lvs;
	struct lvol_store_bdev lvs_bdev;
	struct spdk_lvol lvol;
	struct spdk_bdev bdev;
};

static void
ut_resv_node_init(struct ut_resv_node *n, bool leader)
{
	memset(n, 0, sizeof(*n));
	TAILQ_INIT(&n->lvs.lvols);
	n->lvs.thread = spdk_get_thread();
	n->lvs.leader = leader;
	n->lvs.node_role = leader ? NODE_PRIMARY : NODE_SECONDARY;
	n->lvol.lvol_store = &n->lvs;
	n->lvol.blob_id = 9;
	n->lvol.map_id = 3;
	n->lvol.blob = (struct spdk_blob *)0x1;
	n->lvol.bdev = &n->bdev;
	n->lvol.leader = leader;
	TAILQ_INSERT_TAIL(&n->lvs.lvols, &n->lvol, link);
	n->lvs.lvol_map.lvol[3] = &n->lvol;
	n->bdev.module = &g_lvol_if;
	n->bdev.ctxt = &n->lvol;
	n->lvs_bdev.lvs = &n->lvs;
	TAILQ_INSERT_TAIL(&g_spdk_lvol_pairs, &n->lvs_bdev, lvol_stores);
	/* A device of its own, so a channel leaked by one test cannot hold the next */
	SPDK_CU_ASSERT_FATAL(g_ut_hub_ndev < (int)SPDK_COUNTOF(g_ut_hub_devs));
	g_ut_hub_dev = &g_ut_hub_devs[g_ut_hub_ndev++];
	g_ut_hub_channels = 0;
	spdk_io_device_register(g_ut_hub_dev, ut_hub_ch_create, ut_hub_ch_destroy, 0, "ut_hub");
	g_ut_hub_registered = true;
	g_hub_ncmds = 0;
	g_resv_changed_calls = 0;
	g_resv_xattr_set = false;
	vbdev_lvol_set_resv_changed_cb(ut_resv_changed, NULL);
}

static bool g_ut_hub_unregistered;

static void
ut_hub_unregistered(void *io_device)
{
	g_ut_hub_unregistered = true;
}

/* Unregister the hub device the way bdev_nvme does when it deletes a hub path:
 * it completes only once every channel on it has been released. */
static bool
ut_hub_unregister(void)
{
	if (!g_ut_hub_registered) {
		return g_ut_hub_unregistered;
	}
	g_ut_hub_registered = false;
	g_ut_hub_unregistered = false;
	spdk_io_device_unregister(g_ut_hub_dev, ut_hub_unregistered);
	poll_threads();
	return g_ut_hub_unregistered;
}

static void
ut_resv_node_fini(struct ut_resv_node *n)
{
	/* The lvolstore goes away as _vbdev_lvs_remove_cb has it go */
	vbdev_lvol_resv_hub_detach(&n->lvs_bdev);
	poll_threads();
	CU_ASSERT(ut_hub_unregister());
	TAILQ_REMOVE(&g_spdk_lvol_pairs, &n->lvs_bdev, lvol_stores);
	pthread_mutex_lock(&g_resv_mutex);
	free(n->lvol.resv_cache);
	n->lvol.resv_cache = NULL;
	pthread_mutex_unlock(&g_resv_mutex);
	vbdev_lvol_set_resv_changed_cb(NULL, NULL);
	g_hub_ncmds = 0;
}

static void
ut_lvol_resv_generation_order(void)
{
	struct ut_resv_node n;
	uint8_t buf[32];

	ut_resv_node_init(&n, false);

	/* A newer state replaces the copy and says so; an older or equal one is ignored */
	CU_ASSERT(vbdev_lvol_resv_install(&n.bdev, buf, ut_resv_enc(buf, 5, 0xa)) == 1);
	CU_ASSERT(ut_cached_generation(&n.bdev) == 5);
	CU_ASSERT(g_resv_changed_calls == 1);
	CU_ASSERT(vbdev_lvol_resv_install(&n.bdev, buf, ut_resv_enc(buf, 4, 0xb)) == 0);
	CU_ASSERT(vbdev_lvol_resv_install(&n.bdev, buf, ut_resv_enc(buf, 5, 0xc)) == 0);
	CU_ASSERT(ut_cached_generation(&n.bdev) == 5);
	CU_ASSERT(g_resv_changed_calls == 1);
	CU_ASSERT(vbdev_lvol_resv_install(&n.bdev, buf, ut_resv_enc(buf, 7, 0xd)) == 1);
	CU_ASSERT(ut_cached_generation(&n.bdev) == 7);

	/* Rereading metadata that is older than what this node already holds keeps it */
	g_resv_xattr_len = ut_resv_enc(g_resv_xattr, 6, 0xe);
	g_resv_xattr_set = true;
	vbdev_lvol_resv_refresh(&n.lvol);
	CU_ASSERT(ut_cached_generation(&n.bdev) == 7);
	g_resv_xattr_len = ut_resv_enc(g_resv_xattr, 8, 0xf);
	vbdev_lvol_resv_refresh(&n.lvol);
	CU_ASSERT(ut_cached_generation(&n.bdev) == 8);

	/* The leader owns the state: nothing is installed over it */
	n.lvol.leader = true;
	CU_ASSERT(vbdev_lvol_resv_install(&n.bdev, buf, ut_resv_enc(buf, 9, 0x1)) == -EPERM);
	CU_ASSERT(vbdev_lvol_resv_install(&n.bdev, "garbage", 7) == -EPERM);
	n.lvol.leader = false;
	CU_ASSERT(vbdev_lvol_resv_install(&n.bdev, "garbage", 7) == -EINVAL);

	/* Nor a state lib/nvmf could not decode: a newer encoding version, a registrant
	 * count the length does not carry, or a holder that is no registrant. (Copilot
	 * review on #77, 4282821619.) */
	ut_resv_enc(buf, 20, 0x1);
	buf[4] = 2;
	CU_ASSERT(vbdev_lvol_resv_install(&n.bdev, buf, 32) == -EINVAL);
	ut_resv_enc(buf, 20, 0x1);
	to_le16(&buf[8], 1);
	CU_ASSERT(vbdev_lvol_resv_install(&n.bdev, buf, 32) == -EINVAL);
	ut_resv_enc(buf, 20, 0x1);
	buf[7] = 0;
	CU_ASSERT(vbdev_lvol_resv_install(&n.bdev, buf, 32) == -EINVAL);
	CU_ASSERT(ut_cached_generation(&n.bdev) == 8);

	ut_resv_node_fini(&n);
}

static const struct vbdev_lvol_resv_exec_msg *g_exec_msg_seen;
static struct vbdev_lvol_resv_exec_msg g_exec_msg_copy;
static struct spdk_bdev *g_exec_bdev;
static vbdev_lvol_resv_exec_done g_exec_done;
static void *g_exec_done_arg;

/* A follower holds the state it fetched from the leader in its copy only; the blob it
 * opened has no xattr. Rereading the metadata, which every metadata update the leader
 * pushes does, keeps that state instead of emptying it. (Copilot review on #77,
 * 4282821677.) */
static void
ut_lvol_resv_follower_keeps_fetched_state(void)
{
	struct ut_resv_node n;
	uint8_t buf[32];

	ut_resv_node_init(&n, false);
	CU_ASSERT(vbdev_lvol_resv_install(&n.bdev, buf, ut_resv_enc(buf, 5, 0xa)) == 1);
	g_resv_xattr_set = false;
	vbdev_lvol_resv_refresh(&n.lvol);
	CU_ASSERT(ut_cached_generation(&n.bdev) == 5);

	/* A newer state in the metadata still replaces it */
	g_resv_xattr_len = ut_resv_enc(g_resv_xattr, 6, 0xb);
	g_resv_xattr_set = true;
	vbdev_lvol_resv_refresh(&n.lvol);
	CU_ASSERT(ut_cached_generation(&n.bdev) == 6);

	ut_resv_node_fini(&n);
}

/* A store whose sync fails leaves nothing behind: the previous value, or its absence,
 * is back in the metadata and synced, and the copy is the previous state. A store that
 * succeeds is the copy at once. (Copilot review on #77, 4282821766 and 4282821712.) */
static void
ut_lvol_resv_store_failure_restores_xattr(void)
{
	struct ut_resv_node n;
	uint8_t enc[32];

	ut_resv_node_init(&n, true);
	g_resv_sync_calls = 0;

	/* No state yet: a failed first store removes its value again */
	g_resv_sync_next_rc = -EIO;
	vbdev_lvol_resv_put(&n.bdev, enc, ut_resv_enc(enc, 1, 0x11), ut_resv_put_done, NULL);
	poll_threads();
	CU_ASSERT(g_resv_put_rc == -EIO);
	CU_ASSERT(!g_resv_xattr_set);
	CU_ASSERT(g_resv_sync_calls == 2);
	CU_ASSERT(ut_cached_generation(&n.bdev) == UINT64_MAX);

	/* A stored state is the copy */
	vbdev_lvol_resv_put(&n.bdev, enc, ut_resv_enc(enc, 1, 0x11), ut_resv_put_done, NULL);
	poll_threads();
	CU_ASSERT(g_resv_put_rc == 0);
	CU_ASSERT(ut_cached_generation(&n.bdev) == 1);

	/* A failed later store puts the stored state back */
	g_resv_sync_calls = 0;
	g_resv_sync_next_rc = -ENOMEM;
	vbdev_lvol_resv_put(&n.bdev, enc, ut_resv_enc(enc, 2, 0x22), ut_resv_put_done, NULL);
	poll_threads();
	CU_ASSERT(g_resv_put_rc == -ENOMEM);
	CU_ASSERT(g_resv_sync_calls == 2);
	SPDK_CU_ASSERT_FATAL(g_resv_xattr_set && g_resv_xattr_len == 32);
	CU_ASSERT(from_le64(&g_resv_xattr[16]) == 1);
	CU_ASSERT(ut_cached_generation(&n.bdev) == 1);

	ut_resv_node_fini(&n);
}

static void
ut_resv_exec(struct spdk_bdev *bdev, const struct vbdev_lvol_resv_exec_msg *msg,
	     vbdev_lvol_resv_exec_done done, void *done_arg, void *ctx)
{
	g_exec_bdev = bdev;
	g_exec_msg_seen = msg;
	g_exec_msg_copy = *msg;
	g_exec_done = done;
	g_exec_done_arg = done_arg;
}

static void
ut_lvol_hub_resv_leader(void)
{
	struct ut_resv_node n;
	struct spdk_lvol hub = {};
	struct spdk_bdev_io *io;
	struct vbdev_lvol_resv_exec_msg msg = {};
	uint8_t buf[4096], enc[32];
	uint32_t epoch;

	ut_resv_node_init(&n, true);
	hub.lvol_store = &n.lvs;
	hub.hublvol = true;
	io = calloc(1, sizeof(*io) + sizeof(struct vbdev_lvol_io));
	SPDK_CU_ASSERT_FATAL(io != NULL);
	io->type = SPDK_BDEV_IO_TYPE_NVME_IO;
	g_resv_put_calls = 0;
	g_done_calls = 0;

	/* The epoch changes with every stored change */
	io->u.nvme_passthru.cmd.opc = VBDEV_LVOL_HUB_OPC_RESV_EPOCH;
	io->u.nvme_passthru.cmd.cdw10 = 3;
	vbdev_lvol_hub_resv_request(&hub, io);
	CU_ASSERT(g_done_calls == 1);
	CU_ASSERT(g_done_sct == SPDK_NVME_SCT_GENERIC && g_done_sc == SPDK_NVME_SC_SUCCESS);
	epoch = g_done_cdw0;
	vbdev_lvol_resv_put(&n.bdev, enc, ut_resv_enc(enc, 4, 0x44), ut_resv_put_done, NULL);
	poll_threads();
	CU_ASSERT(g_resv_put_rc == 0);
	vbdev_lvol_hub_resv_request(&hub, io);
	CU_ASSERT(g_done_calls == 2);
	CU_ASSERT(g_done_cdw0 != epoch);

	/* A fetch returns the lvol's stored state and its length */
	io->u.nvme_passthru.cmd.opc = VBDEV_LVOL_HUB_OPC_RESV_FETCH;
	io->u.nvme_passthru.buf = buf;
	io->u.nvme_passthru.nbytes = sizeof(buf);
	vbdev_lvol_hub_resv_request(&hub, io);
	CU_ASSERT(g_done_calls == 3);
	CU_ASSERT(g_done_sc == SPDK_NVME_SC_SUCCESS);
	CU_ASSERT(g_done_cdw0 == 32);
	CU_ASSERT(memcmp(buf, enc, 32) == 0);

	/* An exec reaches the registered executor as the host it names, and its answer
	 * is the command's status */
	vbdev_lvol_set_resv_exec_cb(ut_resv_exec, NULL);
	msg.magic = VBDEV_LVOL_RESV_EXEC_MAGIC;
	msg.version = 1;
	msg.opc = SPDK_NVME_OPC_RESERVATION_ACQUIRE;
	msg.cdw10 = 0x201;
	msg.data_len = 16;
	msg.data[0] = 0x44;
	snprintf(msg.hostnqn, sizeof(msg.hostnqn), "nqn.host-b");
	memcpy(buf, &msg, sizeof(msg));
	io->u.nvme_passthru.cmd.opc = VBDEV_LVOL_HUB_OPC_RESV_EXEC;
	io->u.nvme_passthru.nbytes = sizeof(msg);
	vbdev_lvol_hub_resv_request(&hub, io);
	CU_ASSERT(g_done_calls == 3);
	CU_ASSERT(g_exec_bdev == &n.bdev);
	CU_ASSERT(g_exec_msg_copy.opc == SPDK_NVME_OPC_RESERVATION_ACQUIRE);
	CU_ASSERT(g_exec_msg_copy.cdw10 == 0x201);
	CU_ASSERT(g_exec_msg_copy.data[0] == 0x44);
	CU_ASSERT(strcmp(g_exec_msg_copy.hostnqn, "nqn.host-b") == 0);
	g_exec_done(g_exec_done_arg, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_RESERVATION_CONFLICT);
	poll_threads();
	CU_ASSERT(g_done_calls == 4);
	CU_ASSERT(g_done_sc == SPDK_NVME_SC_RESERVATION_CONFLICT);

	/* A message that is not one is refused, as is an unknown map id */
	buf[0] ^= 0xff;
	vbdev_lvol_hub_resv_request(&hub, io);
	CU_ASSERT(g_done_calls == 5);
	CU_ASSERT(g_done_sc == SPDK_NVME_SC_INVALID_FIELD);
	io->u.nvme_passthru.cmd.opc = VBDEV_LVOL_HUB_OPC_RESV_EPOCH;
	io->u.nvme_passthru.cmd.cdw10 = 17;
	vbdev_lvol_hub_resv_request(&hub, io);
	CU_ASSERT(g_done_sc == SPDK_NVME_SC_INVALID_FIELD);

	/* 0xffff is one past the map: whatever follows it in memory is never taken for an
	 * lvol. The hub descriptor follows it, so make that look like one. */
	SPDK_CU_ASSERT_FATAL((char *)&n.lvs.hub_dev == (char *)n.lvs.lvol_map.lvol +
			     SPDK_COUNTOF(n.lvs.lvol_map.lvol) * sizeof(n.lvs.lvol_map.lvol[0]));
	n.lvs.hub_dev.desc = (struct spdk_bdev_desc *)&n.lvol;
	io->u.nvme_passthru.cmd.cdw10 = 0xffff;
	vbdev_lvol_hub_resv_request(&hub, io);
	CU_ASSERT(g_done_sc == SPDK_NVME_SC_INVALID_FIELD);
	n.lvs.hub_dev.desc = NULL;

	/* A node that is not the leader does not answer for the state */
	n.lvs.leader = false;
	io->u.nvme_passthru.cmd.cdw10 = 3;
	vbdev_lvol_hub_resv_request(&hub, io);
	CU_ASSERT(g_done_sc == SPDK_NVME_SC_NAMESPACE_NOT_READY);

	vbdev_lvol_set_resv_exec_cb(NULL, NULL);
	free(io);
	ut_resv_node_fini(&n);
}

/* The leader's nvmf target hands a reservation command arriving on its hublvol to the
 * bdev layer through spdk_bdev_nvme_iov_passthru_md (lib/nvmf/ctrlr_bdev.c), which
 * gates on NVME_IO support but submits an I/O of type NVME_IOV_MD with the data in
 * iovs (lib/bdev/bdev.c). This builds the I/O exactly that way and submits it through
 * the lvol bdev's own submit_request, the path a command from another node takes. */
static void
ut_lvol_hub_resv_as_nvmf_submits(void)
{
	struct ut_resv_node n;
	struct spdk_lvol hub = {};
	struct spdk_bdev hub_bdev = {};
	struct spdk_bdev_io *io;
	uint8_t buf[4096], enc[32];
	struct iovec iov[2];
	int calls;

	ut_resv_node_init(&n, true);
	hub.lvol_store = &n.lvs;
	hub.hublvol = true;
	hub.blob = (struct spdk_blob *)0x1;
	hub_bdev.ctxt = &hub;
	hub_bdev.fn_table = &vbdev_lvol_fn_table;
	hub_bdev.module = &g_lvol_if;

	/* What spdk_bdev_nvme_iov_passthru_md checks before it submits */
	CU_ASSERT(hub_bdev.fn_table->io_type_supported(&hub, SPDK_BDEV_IO_TYPE_NVME_IO));

	io = calloc(1, sizeof(*io) + sizeof(struct vbdev_lvol_io));
	SPDK_CU_ASSERT_FATAL(io != NULL);
	io->bdev = &hub_bdev;
	io->type = SPDK_BDEV_IO_TYPE_NVME_IOV_MD;
	io->u.nvme_passthru.cmd.opc = VBDEV_LVOL_HUB_OPC_RESV_EPOCH;
	io->u.nvme_passthru.cmd.cdw10 = 3;
	io->u.nvme_passthru.iovs = NULL;
	io->u.nvme_passthru.iovcnt = 0;
	io->u.nvme_passthru.nbytes = 0;
	io->u.nvme_passthru.md_buf = NULL;
	io->u.nvme_passthru.md_len = 0;
	io->internal.status = SPDK_BDEV_IO_STATUS_PENDING;
	calls = g_done_calls;

	hub_bdev.fn_table->submit_request(g_ch, io);
	CU_ASSERT(g_done_calls == calls + 1);
	CU_ASSERT(g_done_sct == SPDK_NVME_SCT_GENERIC && g_done_sc == SPDK_NVME_SC_SUCCESS);
	CU_ASSERT(io->internal.status != SPDK_BDEV_IO_STATUS_FAILED);

	/* A fetch writes the stored state into the request's iovs, split as nvmf may */
	vbdev_lvol_resv_put(&n.bdev, enc, ut_resv_enc(enc, 4, 0x44), ut_resv_put_done, NULL);
	poll_threads();
	CU_ASSERT(g_resv_put_rc == 0);
	memset(buf, 0, sizeof(buf));
	iov[0].iov_base = buf;
	iov[0].iov_len = 16;
	iov[1].iov_base = buf + 16;
	iov[1].iov_len = sizeof(buf) - 16;
	io->u.nvme_passthru.cmd.opc = VBDEV_LVOL_HUB_OPC_RESV_FETCH;
	io->u.nvme_passthru.iovs = iov;
	io->u.nvme_passthru.iovcnt = 2;
	io->u.nvme_passthru.nbytes = sizeof(buf);
	calls = g_done_calls;
	hub_bdev.fn_table->submit_request(g_ch, io);
	CU_ASSERT(g_done_calls == calls + 1);
	CU_ASSERT(g_done_sc == SPDK_NVME_SC_SUCCESS);
	CU_ASSERT(g_done_cdw0 == 32);
	CU_ASSERT(memcmp(buf, enc, 32) == 0);

	free(io);
	ut_resv_node_fini(&n);
}

/* A plain NVME_IO carries its data in buf. The bdev layer recycles bdev_io objects
 * without clearing the union, so one can still hold the iovs and iovcnt of an
 * NVME_IOV_MD it served before; those must not be read or written. (Copilot review on
 * #77, 4282821545.) */
static void
ut_lvol_hub_resv_plain_io_ignores_stale_iovs(void)
{
	struct ut_resv_node n;
	struct spdk_lvol hub = {};
	struct spdk_bdev_io *io;
	uint8_t buf[4096], stale[16], enc[32];
	struct iovec stale_iov;

	ut_resv_node_init(&n, true);
	hub.lvol_store = &n.lvs;
	hub.hublvol = true;
	vbdev_lvol_resv_put(&n.bdev, enc, ut_resv_enc(enc, 4, 0x44), ut_resv_put_done, NULL);
	poll_threads();
	CU_ASSERT(g_resv_put_rc == 0);

	io = calloc(1, sizeof(*io) + sizeof(struct vbdev_lvol_io));
	SPDK_CU_ASSERT_FATAL(io != NULL);
	io->type = SPDK_BDEV_IO_TYPE_NVME_IO;
	io->u.nvme_passthru.cmd.opc = VBDEV_LVOL_HUB_OPC_RESV_FETCH;
	io->u.nvme_passthru.cmd.cdw10 = 3;
	io->u.nvme_passthru.buf = buf;
	io->u.nvme_passthru.nbytes = sizeof(buf);
	/* Left over from an earlier NVME_IOV_MD, and too short for the state */
	memset(stale, 0xa5, sizeof(stale));
	stale_iov.iov_base = stale;
	stale_iov.iov_len = sizeof(stale);
	io->u.nvme_passthru.iovs = &stale_iov;
	io->u.nvme_passthru.iovcnt = 1;
	memset(buf, 0, sizeof(buf));

	vbdev_lvol_hub_resv_request(&hub, io);
	CU_ASSERT(g_done_sc == SPDK_NVME_SC_SUCCESS);
	CU_ASSERT(g_done_cdw0 == 32);
	CU_ASSERT(memcmp(buf, enc, 32) == 0);
	CU_ASSERT(stale[0] == 0xa5 && stale[sizeof(stale) - 1] == 0xa5);

	free(io);
	ut_resv_node_fini(&n);
}

/* A hub that keeps failing must not be asked every poll: the first failure is retried
 * on the next poll, and each further one doubles the polls skipped, up to a cap. The
 * first success asks every poll again. */
static void
ut_lvol_resv_sync_backoff(void)
{
	struct ut_resv_node n;
	int fails, skipped, k;

	ut_resv_node_init(&n, false);
	n.lvs.hub_dev.state = HUBLVOL_CONNECTED;
	n.lvs.hub_dev.desc = (struct spdk_bdev_desc *)0x2;

	for (fails = 1; fails <= 10; fails++) {
		vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
		SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
		CU_ASSERT(g_hub_cmds[0].cmd.opc == VBDEV_LVOL_HUB_OPC_RESV_EPOCH);
		ut_hub_answer(0, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_INTERNAL_DEVICE_ERROR, NULL, 0);
		CU_ASSERT(g_hub_ncmds == 0);
		/* After the f-th failure in a row, 2^(f-1) - 1 polls send nothing, capped */
		skipped = spdk_min((1 << (fails - 1)) - 1, VBDEV_LVOL_RESV_SYNC_MAX_SKIP);
		for (k = 0; k < skipped; k++) {
			vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
			CU_ASSERT(g_hub_ncmds == 0);
		}
	}

	/* The first success asks on every poll again */
	vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
	ut_hub_answer(0x10001, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);	/* the fetch of the unseen epoch */
	ut_hub_answer(0, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	CU_ASSERT(g_hub_ncmds == 0);
	vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
	CU_ASSERT(g_hub_ncmds == 1);
	ut_hub_answer(0x10001, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	CU_ASSERT(g_hub_ncmds == 0);

	ut_resv_node_fini(&n);
}

/*
 * A non-leader keeps the leader's state as the bytes it fetched, so a registrant's
 * same-key Register count (lib/nvmf's encoding) reaches every node
 * unchanged.
 */
static void
ut_lvol_resv_fetch_keeps_register_count(void)
{
	struct ut_resv_node n;
	uint8_t enc[64], out[128];
	size_t len = sizeof(out);

	ut_resv_node_init(&n, false);
	n.lvs.hub_dev.state = HUBLVOL_CONNECTED;
	n.lvs.hub_dev.desc = (struct spdk_bdev_desc *)0x2;

	memset(enc, 0, sizeof(enc));
	memcpy(enc, "SBRV", 4);
	enc[4] = 1;	/* the version lib/nvmf writes; the count is in the entry's bytes 24-27 */
	enc[7] = 0xff;
	enc[8] = 1;
	to_le64(&enc[16], 5);
	memset(&enc[32], 0x5a, 16);
	to_le64(&enc[48], 0xa1);
	to_le32(&enc[56], 3);

	vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
	ut_hub_answer(0x10001, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
	CU_ASSERT(g_hub_cmds[0].cmd.opc == VBDEV_LVOL_HUB_OPC_RESV_FETCH);
	ut_hub_answer(sizeof(enc), SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, enc, sizeof(enc));

	SPDK_CU_ASSERT_FATAL(vbdev_lvol_resv_get(&n.bdev, out, &len) == 0);
	CU_ASSERT(len == sizeof(enc));
	CU_ASSERT(memcmp(out, enc, sizeof(enc)) == 0);
	CU_ASSERT(from_le32(&out[56]) == 3);

	ut_resv_node_fini(&n);
}

static void
ut_lvol_resv_sync_from_leader(void)
{
	struct ut_resv_node n;
	struct spdk_nvme_cmd cmd;
	uint8_t enc[32];

	ut_resv_node_init(&n, false);
	n.lvs.hub_dev.state = HUBLVOL_CONNECTED;
	n.lvs.hub_dev.desc = (struct spdk_bdev_desc *)0x2;

	/* The first poll asks the leader for its epoch, and an unseen one fetches every lvol */
	vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
	CU_ASSERT(g_hub_cmds[0].cmd.opc == VBDEV_LVOL_HUB_OPC_RESV_EPOCH);
	CU_ASSERT(g_hub_cmds[0].cmd.cdw10 == 3);
	/* One poll at a time */
	vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
	CU_ASSERT(g_hub_ncmds == 1);
	ut_hub_answer(0x10001, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
	CU_ASSERT(g_hub_cmds[0].cmd.opc == VBDEV_LVOL_HUB_OPC_RESV_FETCH);
	CU_ASSERT(g_hub_cmds[0].cmd.cdw10 == 3);
	cmd = ut_hub_answer(32, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, enc,
			    ut_resv_enc(enc, 3, 0x33));
	CU_ASSERT(ut_cached_generation(&n.bdev) == 3);
	CU_ASSERT(g_resv_changed_calls == 1);
	CU_ASSERT(g_resv_changed_bdev == &n.bdev);

	/* The same epoch fetches nothing */
	vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
	ut_hub_answer(0x10001, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	CU_ASSERT(g_hub_ncmds == 0);

	/* A changed epoch fetches again; a state older than the one held is not applied */
	vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
	ut_hub_answer(0x10002, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
	ut_hub_answer(32, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, enc, ut_resv_enc(enc, 2, 0x22));
	CU_ASSERT(ut_cached_generation(&n.bdev) == 3);
	CU_ASSERT(g_resv_changed_calls == 1);

	/* A failed fetch is retried on the next poll, though the epoch did not change */
	vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
	ut_hub_answer(0x10003, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	ut_hub_answer(0, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_NAMESPACE_NOT_READY, NULL, 0);
	vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
	ut_hub_answer(0x10003, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
	ut_hub_answer(32, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, enc, ut_resv_enc(enc, 4, 0x44));
	CU_ASSERT(ut_cached_generation(&n.bdev) == 4);

	/* A state that arrives but cannot be installed fails the round: the next poll
	 * fetches again although the epoch is the same. (Copilot review on #77,
	 * 4282821821.) */
	vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
	ut_hub_answer(0x10004, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
	ut_resv_enc(enc, 5, 0x55);
	enc[4] = 2;
	ut_hub_answer(32, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, enc, 32);
	CU_ASSERT(ut_cached_generation(&n.bdev) == 4);
	vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
	ut_hub_answer(0x10004, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
	CU_ASSERT(g_hub_cmds[0].cmd.opc == VBDEV_LVOL_HUB_OPC_RESV_FETCH);
	ut_hub_answer(32, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, enc, ut_resv_enc(enc, 5, 0x55));
	CU_ASSERT(ut_cached_generation(&n.bdev) == 5);

	/* No hub, or this node is the leader: nothing is asked */
	n.lvs.hub_dev.state = HUBLVOL_DISCONNECTED;
	vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
	CU_ASSERT(g_hub_ncmds == 0);
	n.lvs.hub_dev.state = HUBLVOL_CONNECTED;
	n.lvs.leader = true;
	vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
	CU_ASSERT(g_hub_ncmds == 0);
	(void)cmd;

	ut_resv_node_fini(&n);
}

/* A hub that disconnects gives back its channel, once the command in flight on it
 * has finished, so bdev_nvme can delete the hub path (lab-talos, 2026-10-11: "NVMe
 * path 'LVS_2/hublvol' still exists after delete", and the node restart aborted). */
static void
ut_lvol_resv_hub_released_on_disconnect(void)
{
	struct ut_resv_node n;

	ut_resv_node_init(&n, false);
	n.lvs.hub_dev.state = HUBLVOL_CONNECTED;
	n.lvs.hub_dev.desc = UT_HUB_DESC;

	vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
	CU_ASSERT(g_ut_hub_channels == 1);

	/* The hub goes away while the epoch request is still out */
	n.lvs.hub_dev.state = HUBLVOL_NOT_CONNECTED;
	vbdev_lvol_resv_sync_poll(NULL);
	poll_threads();
	CU_ASSERT(g_ut_hub_channels == 1);	/* not while a command uses it */
	ut_hub_answer(0, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_ABORTED_SQ_DELETION, NULL, 0);
	vbdev_lvol_resv_sync_poll(NULL);
	poll_threads();
	CU_ASSERT(g_ut_hub_channels == 0);
	CU_ASSERT(ut_hub_unregister());

	ut_resv_node_fini(&n);
}

/* A node that becomes the leader asks no one, so its channel on the hub goes back,
 * though the hub was not reported gone */
static void
ut_lvol_resv_hub_released_on_leadership(void)
{
	struct ut_resv_node n;

	ut_resv_node_init(&n, false);
	n.lvs.hub_dev.state = HUBLVOL_CONNECTED;
	n.lvs.hub_dev.desc = UT_HUB_DESC;

	vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
	ut_hub_answer(0x10001, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	ut_hub_answer(0, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_ABORTED_SQ_DELETION, NULL, 0);
	CU_ASSERT(g_ut_hub_channels == 1);

	n.lvs.leader = true;
	vbdev_lvol_resv_sync_poll(NULL);
	poll_threads();
	CU_ASSERT(g_ut_hub_channels == 0);
	CU_ASSERT(ut_hub_unregister());

	ut_resv_node_fini(&n);
}

/* Removing the lvolstore gives back the hub channel it held */
static void
ut_lvol_resv_hub_released_on_lvs_remove(void)
{
	struct ut_resv_node n;
	struct lvol_store_bdev *lb;
	struct spdk_lvs_req *req;

	ut_resv_node_init(&n, false);
	n.lvs.hub_dev.state = HUBLVOL_CONNECTED;
	n.lvs.hub_dev.desc = UT_HUB_DESC;
	TAILQ_REMOVE(&g_spdk_lvol_pairs, &n.lvs_bdev, lvol_stores);
	lb = calloc(1, sizeof(*lb));
	req = calloc(1, sizeof(*req));
	SPDK_CU_ASSERT_FATAL(lb != NULL && req != NULL);
	lb->lvs = &n.lvs;
	lb->req = req;
	TAILQ_INSERT_TAIL(&g_spdk_lvol_pairs, lb, lvol_stores);

	vbdev_lvol_resv_sync_lvs(lb);
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
	ut_hub_answer(0x10001, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	ut_hub_answer(0, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_ABORTED_SQ_DELETION, NULL, 0);
	CU_ASSERT(g_ut_hub_channels == 1);

	_vbdev_lvs_remove_cb(lb, 0);	/* frees lb and req */
	poll_threads();
	CU_ASSERT(g_ut_hub_channels == 0);
	CU_ASSERT(ut_hub_unregister());

	TAILQ_INSERT_TAIL(&g_spdk_lvol_pairs, &n.lvs_bdev, lvol_stores);
	ut_resv_node_fini(&n);
}

static bool
ut_hub_attached(struct vbdev_lvol_resv_hub *hub)
{
	return hub != NULL && hub->lvs_bdev != NULL;
}

/* The hub lets go of the lvolstore before it is unloaded, not when the unload has
 * completed: spdk_lvs_unload frees the lvolstore before its completion, and a hub
 * command completing in between followed lvs_bdev into freed memory. (Copilot review
 * on #77, 4282821461.) */
static void
ut_lvol_resv_hub_detached_before_unload(void)
{
	struct ut_resv_node n;
	struct lvol_store_bdev *lb;
	int cb_rc = -1;

	ut_resv_node_init(&n, false);
	n.lvs.hub_dev.state = HUBLVOL_CONNECTED;
	n.lvs.hub_dev.desc = UT_HUB_DESC;
	TAILQ_REMOVE(&g_spdk_lvol_pairs, &n.lvs_bdev, lvol_stores);
	lb = calloc(1, sizeof(*lb));
	SPDK_CU_ASSERT_FATAL(lb != NULL);
	lb->lvs = &n.lvs;
	TAILQ_INSERT_TAIL(&g_spdk_lvol_pairs, lb, lvol_stores);

	/* A fetch is out on the hub when the lvolstore is removed */
	vbdev_lvol_resv_sync_lvs(lb);
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
	ut_hub_answer(0x10001, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
	SPDK_CU_ASSERT_FATAL(lb->resv_hub != NULL);
	g_unload_watch_hub = lb->resv_hub;
	g_unload_record_only = true;
	g_unload_saw_hub_attached = true;

	/* What vbdev_lvs_unload's poller runs once the transfer devices are gone */
	_vbdev_lvs_remove(&n.lvs, ut_resv_put_done, &cb_rc, false);	/* frees lb */
	poll_threads();
	CU_ASSERT(!g_unload_saw_hub_attached);

	/* The fetch completes after the lvolstore is gone, and finds nothing */
	ut_hub_answer(32, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	poll_threads();
	CU_ASSERT(g_ut_hub_channels == 0);

	g_unload_record_only = false;
	g_unload_watch_hub = NULL;
	TAILQ_INSERT_TAIL(&g_spdk_lvol_pairs, &n.lvs_bdev, lvol_stores);
	ut_resv_node_fini(&n);
}

/* lib/lvol frees the lvolstore when it starts the blobstore unload or destroy, and
 * lvs_bdev stays on g_spdk_lvol_pairs until that completes. In between, neither the
 * sync poller nor a sync it queued just before may follow lvs_bdev->lvs, nor make a
 * new hub (test_replication exec_sync_lvs_mga_source_degraded: ASan
 * heap-use-after-free in vbdev_lvol_resv_sync_poll during bdev_lvol_delete_lvstore). */
/* On a secondary, the delete of a snapshot starts a failover update of the
 * snapshot above it. A delete of that blob while the update runs answers
 * -EBUSY at once (the control plane retries) and touches nothing. */
static int g_ut_destroy_rc;
static int g_ut_destroy_calls;

static void
ut_destroy_done(void *cb_arg, int rc)
{
	g_ut_destroy_rc = rc;
	g_ut_destroy_calls++;
}

static void
ut_lvol_destroy_secondary_busy_while_updating(void)
{
	struct ut_resv_node n;

	ut_resv_node_init(&n, false);
	g_ut_destroy_calls = 0;
	g_ut_destroy_rc = 0;

	MOCK_SET(spdk_blob_locked_operation_in_progress, true);
	vbdev_lvol_destroy(&n.lvol, ut_destroy_done, NULL, true);
	poll_threads();
	MOCK_SET(spdk_blob_locked_operation_in_progress, false);

	CU_ASSERT(g_ut_destroy_calls == 1);
	CU_ASSERT(g_ut_destroy_rc == -EBUSY);
	CU_ASSERT(n.lvol.action_in_progress == false);
	CU_ASSERT(n.lvol.blob == (struct spdk_blob *)0x1);
	CU_ASSERT(TAILQ_FIRST(&n.lvs.lvols) == &n.lvol);

	ut_resv_node_fini(&n);
}

/*
 * bf34 (2026-11-24): on a secondary, SNAP_2195 kept a clone entry for a blob
 * the node never exposed (a replaced lvol's stale instance, dropped at
 * examine). Every sync delete of the snapshot counted it and failed with
 * -EPERM for good. A non-leader drops clone entries without an open blob
 * before counting; a leader counts as before, and two live clones still
 * refuse the delete.
 */
static void
ut_lvol_destroy_secondary_phantom_clone(void)
{
	struct ut_resv_node n;

	/* non-leader, one live clone + one phantom: the count passes; the busy
	 * mock stops the delete right after it */
	ut_resv_node_init(&n, false);
	g_ut_destroy_calls = 0;
	g_ut_drop_calls = 0;
	g_ut_clone_count = 2;
	g_ut_phantom_clones = 1;
	MOCK_SET(spdk_blob_locked_operation_in_progress, true);
	vbdev_lvol_destroy(&n.lvol, ut_destroy_done, NULL, true);
	poll_threads();
	CU_ASSERT(g_ut_drop_calls == 1);
	CU_ASSERT(g_ut_destroy_calls == 1);
	CU_ASSERT(g_ut_destroy_rc == -EBUSY);

	/* non-leader, two live clones: still refused */
	g_ut_destroy_calls = 0;
	g_ut_drop_calls = 0;
	g_ut_clone_count = 2;
	g_ut_phantom_clones = 0;
	vbdev_lvol_destroy(&n.lvol, ut_destroy_done, NULL, true);
	poll_threads();
	CU_ASSERT(g_ut_drop_calls == 1);
	CU_ASSERT(g_ut_destroy_calls == 1);
	CU_ASSERT(g_ut_destroy_rc == -EPERM);
	MOCK_SET(spdk_blob_locked_operation_in_progress, false);
	ut_resv_node_fini(&n);

	/* leader: nothing is dropped, the entry counts as before */
	ut_resv_node_init(&n, true);
	g_ut_destroy_calls = 0;
	g_ut_drop_calls = 0;
	g_ut_clone_count = 2;
	g_ut_phantom_clones = 1;
	vbdev_lvol_destroy(&n.lvol, ut_destroy_done, NULL, true);
	poll_threads();
	CU_ASSERT(g_ut_drop_calls == 0);
	CU_ASSERT(g_ut_destroy_calls == 1);
	CU_ASSERT(g_ut_destroy_rc == -EPERM);
	ut_resv_node_fini(&n);

	g_ut_clone_count = 0;
	g_ut_phantom_clones = 0;
}

static void
ut_lvol_resv_sync_skips_detached_lvs(void)
{
	struct ut_resv_node *n;
	struct lvol_store_bdev *lb;

	n = calloc(1, sizeof(*n));
	SPDK_CU_ASSERT_FATAL(n != NULL);
	ut_resv_node_init(n, false);
	n->lvs.hub_dev.state = HUBLVOL_CONNECTED;
	n->lvs.hub_dev.desc = UT_HUB_DESC;
	TAILQ_REMOVE(&g_spdk_lvol_pairs, &n->lvs_bdev, lvol_stores);
	lb = calloc(1, sizeof(*lb));
	SPDK_CU_ASSERT_FATAL(lb != NULL);
	lb->lvs = &n->lvs;
	TAILQ_INSERT_TAIL(&g_spdk_lvol_pairs, lb, lvol_stores);

	/* The poller queues a sync, then the removal starts: the hub lets go of the
	 * lvolstore and lib/lvol frees it while lb is still registered */
	vbdev_lvol_resv_sync_poll(NULL);
	vbdev_lvol_resv_hub_detach(lb);
	free(n);

	poll_threads();		/* the sync queued before the removal */
	vbdev_lvol_resv_sync_poll(NULL);
	poll_threads();
	CU_ASSERT(g_hub_ncmds == 0);
	CU_ASSERT(lb->resv_hub == NULL);
	CU_ASSERT(g_ut_hub_channels == 0);

	/* What _vbdev_lvs_remove_cb does once the blobstore is gone */
	TAILQ_REMOVE(&g_spdk_lvol_pairs, lb, lvol_stores);
	free(lb);
	CU_ASSERT(ut_hub_unregister());
	vbdev_lvol_set_resv_changed_cb(NULL, NULL);
	g_hub_ncmds = 0;
}

/* The lvol library closes the hub descriptor and opens a new one, which can come back
 * at the same address: the channel got on the closed one goes back at the close and
 * is not used for the new hub */
static void
ut_lvol_resv_hub_released_on_close(void)
{
	struct ut_resv_node n;

	ut_resv_node_init(&n, false);
	n.lvs.hub_dev.state = HUBLVOL_CONNECTED;
	n.lvs.hub_dev.desc = UT_HUB_DESC;

	vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
	ut_hub_answer(0x10001, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	ut_hub_answer(0, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_ABORTED_SQ_DELETION, NULL, 0);
	CU_ASSERT(g_ut_hub_channels == 1);

	vbdev_lvol_on_hub_close(&n.lvs, NULL);
	poll_threads();
	CU_ASSERT(g_ut_hub_channels == 0);

	/* The hub is back, its descriptor at the same address: a new channel is got */
	vbdev_lvol_resv_sync_lvs(&n.lvs_bdev);
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
	CU_ASSERT(g_ut_hub_channels == 1);
	ut_hub_answer(0x10001, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	/* The earlier fetch failed, so the same epoch fetches again */
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
	ut_hub_answer(0, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_ABORTED_SQ_DELETION, NULL, 0);

	ut_resv_node_fini(&n);
}

/* The lvolstore goes away while a command is out on the hub: the command completes
 * without reaching it, and the channel goes back after it */
static void
ut_lvol_resv_hub_command_outlives_lvs(void)
{
	struct ut_resv_node n;
	struct lvol_store_bdev *lb;
	struct spdk_lvs_req *req;

	ut_resv_node_init(&n, false);
	n.lvs.hub_dev.state = HUBLVOL_CONNECTED;
	n.lvs.hub_dev.desc = UT_HUB_DESC;
	TAILQ_REMOVE(&g_spdk_lvol_pairs, &n.lvs_bdev, lvol_stores);
	lb = calloc(1, sizeof(*lb));
	req = calloc(1, sizeof(*req));
	SPDK_CU_ASSERT_FATAL(lb != NULL && req != NULL);
	lb->lvs = &n.lvs;
	lb->req = req;
	TAILQ_INSERT_TAIL(&g_spdk_lvol_pairs, lb, lvol_stores);

	vbdev_lvol_resv_sync_lvs(lb);
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
	_vbdev_lvs_remove_cb(lb, 0);	/* frees lb while the epoch request is out */
	poll_threads();
	CU_ASSERT(g_ut_hub_channels == 1);	/* not while a command uses it */
	/* The answer would start a fetch of every lvol if it reached the lvolstore */
	ut_hub_answer(0x10009, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	CU_ASSERT(g_hub_ncmds == 0);
	CU_ASSERT(g_ut_hub_channels == 0);
	CU_ASSERT(ut_hub_unregister());

	TAILQ_INSERT_TAIL(&g_spdk_lvol_pairs, &n.lvs_bdev, lvol_stores);
	ut_resv_node_fini(&n);
}

static int g_fwd_rc = 1;
static uint8_t g_fwd_sct, g_fwd_sc;

static void
ut_resv_forward_done(void *cb_arg, int rc, uint8_t sct, uint8_t sc)
{
	g_fwd_rc = rc;
	g_fwd_sct = sct;
	g_fwd_sc = sc;
}

/* A restarted target starts with the C library's default seed, as a fresh process does:
 * its epoch incarnation must not repeat the one before the restart */
static void
ut_lvol_resv_epoch_incarnation(void)
{
	struct lvol_store_bdev lvs_bdev = {};
	uint32_t first, epoch;
	bool repeated = true;
	int i;

	srand(1);
	first = vbdev_lvol_resv_epoch(&lvs_bdev);
	CU_ASSERT(first != 0);
	for (i = 0; i < 8; i++) {
		srand(1);
		lvs_bdev.resv_epoch = 0;
		epoch = vbdev_lvol_resv_epoch(&lvs_bdev);
		CU_ASSERT((epoch & 0xffff) == 0 && epoch != 0);
		if (epoch != first) {
			repeated = false;
		}
	}
	CU_ASSERT(!repeated);
}

static void
ut_lvol_resv_forward(void)
{
	struct ut_resv_node n;
	struct vbdev_lvol_resv_exec_msg msg = {}, sent;
	uint8_t enc[32];

	ut_resv_node_init(&n, false);
	n.lvs.hub_dev.state = HUBLVOL_CONNECTED;
	n.lvs.hub_dev.desc = (struct spdk_bdev_desc *)0x2;
	msg.magic = VBDEV_LVOL_RESV_EXEC_MAGIC;
	msg.version = 1;
	msg.opc = SPDK_NVME_OPC_RESERVATION_REGISTER;
	msg.data_len = 16;
	msg.data[8] = 0x55;

	/* The command goes to the leader, then the state it left is fetched and installed
	 * before the answer is given */
	g_fwd_rc = 1;
	vbdev_lvol_resv_forward(&n.bdev, &msg, ut_resv_forward_done, NULL);
	poll_threads();
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
	CU_ASSERT(g_hub_cmds[0].cmd.opc == VBDEV_LVOL_HUB_OPC_RESV_EXEC);
	CU_ASSERT(g_hub_cmds[0].cmd.cdw10 == 3);
	SPDK_CU_ASSERT_FATAL(g_hub_cmds[0].nbytes >= sizeof(msg));
	memcpy(&sent, g_hub_cmds[0].buf, sizeof(sent));
	CU_ASSERT(sent.opc == SPDK_NVME_OPC_RESERVATION_REGISTER && sent.data[8] == 0x55);
	ut_hub_answer(0, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	CU_ASSERT(g_fwd_rc == 1);
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
	CU_ASSERT(g_hub_cmds[0].cmd.opc == VBDEV_LVOL_HUB_OPC_RESV_FETCH);
	ut_hub_answer(32, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, enc, ut_resv_enc(enc, 6, 0x55));
	CU_ASSERT(g_fwd_rc == 0);
	CU_ASSERT(g_fwd_sct == SPDK_NVME_SCT_GENERIC && g_fwd_sc == SPDK_NVME_SC_SUCCESS);
	CU_ASSERT(ut_cached_generation(&n.bdev) == 6);

	/* A fetch that fails is asked again: the answer waits for the state */
	vbdev_lvol_resv_forward(&n.bdev, &msg, ut_resv_forward_done, NULL);
	poll_threads();
	g_fwd_rc = 1;
	ut_hub_answer(0, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	ut_hub_answer(0, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_INTERNAL_DEVICE_ERROR, NULL, 0);
	CU_ASSERT(g_fwd_rc == 1);
	SPDK_CU_ASSERT_FATAL(g_hub_ncmds == 1);
	CU_ASSERT(g_hub_cmds[0].cmd.opc == VBDEV_LVOL_HUB_OPC_RESV_FETCH);
	ut_hub_answer(32, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, enc, ut_resv_enc(enc, 7, 0x55));
	CU_ASSERT(g_fwd_rc == 0);
	CU_ASSERT(g_fwd_sc == SPDK_NVME_SC_SUCCESS);
	CU_ASSERT(ut_cached_generation(&n.bdev) == 7);

	/* State that cannot be installed is fetched again too, and a forward whose state
	 * never arrives fails rather than answering with what this node no longer
	 * enforces */
	vbdev_lvol_resv_forward(&n.bdev, &msg, ut_resv_forward_done, NULL);
	poll_threads();
	g_fwd_rc = 1;
	ut_hub_answer(0, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, NULL, 0);
	ut_hub_answer(7, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, "garbage", 7);
	CU_ASSERT(g_fwd_rc == 1);
	while (g_hub_ncmds > 0 && g_fwd_rc == 1) {
		ut_hub_answer(0, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_INTERNAL_DEVICE_ERROR, NULL, 0);
	}
	CU_ASSERT(g_fwd_rc == -EIO);
	CU_ASSERT(g_hub_ncmds == 0);
	CU_ASSERT(ut_cached_generation(&n.bdev) == 7);

	/* The leader's refusal is the answer */
	vbdev_lvol_resv_forward(&n.bdev, &msg, ut_resv_forward_done, NULL);
	poll_threads();
	ut_hub_answer(0, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_RESERVATION_CONFLICT, NULL, 0);
	ut_hub_answer(32, SPDK_NVME_SCT_GENERIC, SPDK_NVME_SC_SUCCESS, enc, ut_resv_enc(enc, 6, 0x55));
	CU_ASSERT(g_fwd_rc == 0);
	CU_ASSERT(g_fwd_sc == SPDK_NVME_SC_RESERVATION_CONFLICT);

	/* Without a hub there is nobody to forward to */
	n.lvs.hub_dev.state = HUBLVOL_DISCONNECTED;
	vbdev_lvol_resv_forward(&n.bdev, &msg, ut_resv_forward_done, NULL);
	poll_threads();
	CU_ASSERT(g_fwd_rc == -ENOTCONN);
	CU_ASSERT(g_hub_ncmds == 0);

	ut_resv_node_fini(&n);
}


/* --- synchronous replication: start and stop ------------------------------ */

static struct spdk_lvol_store g_sync_lvs;
static struct spdk_bdev g_sync_lvol_bdev;	/* the source lvol's own bdev */
static struct spdk_bdev g_sync_ns_bdev;		/* namespace mode: the lvol's size */
static struct spdk_bdev g_sync_hub_bdev;	/* hublvol mode: a hublvol */
static struct spdk_bdev g_sync_bs512_bdev;	/* a different block size, the same count */
static struct spdk_bdev g_sync_cnt_bdev;	/* one block more than the lvol */
static int g_sync_stop_calls;
static int g_sync_stop_rc;
static void *g_sync_stop_arg;
static struct spdk_thread *g_sync_stop_thread;
/* g_ut_bdev_closes when cb_fn ran: the remote bdev is closed before stop answers */
static int g_sync_stop_closes;

static void
ut_sync_stop_done(void *cb_arg, int rc)
{
	g_sync_stop_calls++;
	g_sync_stop_rc = rc;
	g_sync_stop_arg = cb_arg;
	g_sync_stop_thread = spdk_get_thread();
	g_sync_stop_closes = g_ut_bdev_closes;
}

static void
ut_sync_bdev_init(struct spdk_bdev *bdev, const char *name, uint32_t blocklen, uint64_t blockcnt)
{
	memset(bdev, 0, sizeof(*bdev));
	bdev->name = (char *)name;
	bdev->blocklen = blocklen;
	bdev->blockcnt = blockcnt;
}

/* A leader lvstore's lvol with a bdev of 1024 blocks of 4 KiB, and the remote
 * bdevs the tests open. Runs on UT thread 0. */
static struct spdk_lvol *
ut_sync_setup(void)
{
	struct spdk_lvol *lvol;

	set_thread(0);
	memset(&g_sync_lvs, 0, sizeof(g_sync_lvs));
	g_sync_lvs.leader = true;
	lvol = calloc(1, sizeof(*lvol));
	SPDK_CU_ASSERT_FATAL(lvol != NULL);
	lvol->lvol_store = &g_sync_lvs;
	snprintf(lvol->unique_id, sizeof(lvol->unique_id), "sync_lvol");

	ut_sync_bdev_init(&g_sync_lvol_bdev, "sync_lvol", 4096, 1024);
	g_sync_lvol_bdev.ctxt = lvol;
	lvol->bdev = &g_sync_lvol_bdev;
	ut_sync_bdev_init(&g_sync_ns_bdev, "sync_ns", 4096, 1024);
	ut_sync_bdev_init(&g_sync_hub_bdev, "sync_hub", 4096, UINT64_MAX);
	ut_sync_bdev_init(&g_sync_bs512_bdev, "sync_bs512", 512, 1024);
	ut_sync_bdev_init(&g_sync_cnt_bdev, "sync_cnt", 4096, 1025);
	ut_remote_bdev_add(&g_sync_ns_bdev);
	ut_remote_bdev_add(&g_sync_hub_bdev);
	ut_remote_bdev_add(&g_sync_bs512_bdev);
	ut_remote_bdev_add(&g_sync_cnt_bdev);

	g_sync_stop_calls = 0;
	g_sync_stop_rc = -1;
	g_sync_stop_arg = NULL;
	g_sync_stop_thread = NULL;
	g_sync_stop_closes = -1;
	return lvol;
}

static void
ut_sync_teardown(struct spdk_lvol *lvol)
{
	set_thread(0);
	CU_ASSERT(lvol->sync_pair == NULL);
	ut_remote_bdevs_clear();
	CU_ASSERT(g_ut_remote_channels == 0);
	free(lvol);
}

static void
ut_sync_stop_and_poll(struct spdk_lvol *lvol)
{
	int calls = g_sync_stop_calls;

	CU_ASSERT(vbdev_lvol_sync_stop(lvol, ut_sync_stop_done, NULL) == 0);
	poll_threads();
	CU_ASSERT(g_sync_stop_calls == calls + 1);
	CU_ASSERT(lvol->sync_pair == NULL);
}

/* Start requires matching block counts in namespace mode. Hublvol mode
 * limits the source block count to keep offsets below the data-only bit.
 * Check the published offset and flag for each accepted geometry. */
static void
ut_lvol_sync_start_success(void)
{
	static const struct {
		struct spdk_bdev	*remote;
		uint32_t	lvol_id;
		uint64_t	src_blockcnt;
		uint64_t	off_base;
		uint64_t	write_flag;
	} cases[] = {
		{ &g_sync_ns_bdev, 0, 1024, 0, 0 },
		/* 0xFFFE is the highest map id there is */
		{ &g_sync_hub_bdev, 0xFFFE, 1024, 0xFFFEULL << 48, SPDK_LVOL_HUB_DATA_ONLY },
		/* a remote bdev of another size is accepted as a hublvol */
		{ &g_sync_cnt_bdev, 7, 1024, 7ULL << 48, SPDK_LVOL_HUB_DATA_ONLY },
		/* Largest accepted source block count in hublvol mode. */
		{ &g_sync_hub_bdev, 1, SPDK_LVOL_HUB_DATA_ONLY - 1, 1ULL << 48, SPDK_LVOL_HUB_DATA_ONLY },
	};
	struct spdk_lvol *lvol = ut_sync_setup();
	struct lvol_sync_pair *pair;
	int i, opens, closes;

	for (i = 0; i < (int)SPDK_COUNTOF(cases); i++) {
		g_sync_lvol_bdev.blockcnt = cases[i].src_blockcnt;
		opens = g_ut_bdev_opens;
		closes = g_ut_bdev_closes;
		CU_ASSERT(vbdev_lvol_sync_start(lvol, cases[i].remote->name, cases[i].lvol_id) == 0);
		pair = lvol->sync_pair;
		SPDK_CU_ASSERT_FATAL(pair != NULL);
		CU_ASSERT(pair->off_base == cases[i].off_base);
		CU_ASSERT(pair->write_flag == cases[i].write_flag);
		CU_ASSERT(pair->map_id == cases[i].lvol_id);
		CU_ASSERT(pair->refs == 1);
		CU_ASSERT(pair->remote_gone == false);
		CU_ASSERT(pair->remote_errors == 0);
		CU_ASSERT(pair->thread == spdk_get_thread());
		CU_ASSERT(spdk_bdev_desc_get_bdev(pair->desc) == cases[i].remote);
		CU_ASSERT(g_ut_bdev_opens == opens + 1);
		CU_ASSERT(g_ut_bdev_closes == closes);
		CU_ASSERT(pair->desc->write == true);
		/* no channel is taken before a thread's first mirrored write */
		CU_ASSERT(g_ut_remote_channels == 0);
		ut_sync_stop_and_poll(lvol);
	}
	g_sync_lvol_bdev.blockcnt = 1024;
	ut_sync_teardown(lvol);
}

/* A refused start returns rc, leaves sync_pair as it was and leaves no new
 * descriptor open: opened_closed is 1 for a refusal after the remote bdev was
 * opened (it is closed again), 0 for one before. */
static void
ut_sync_refused(struct spdk_lvol *lvol, const char *remote, uint32_t lvol_id, int rc,
		int opened_closed)
{
	struct lvol_sync_pair *before = lvol->sync_pair;
	int opens = g_ut_bdev_opens, closes = g_ut_bdev_closes;

	CU_ASSERT(vbdev_lvol_sync_start(lvol, remote, lvol_id) == rc);
	CU_ASSERT(lvol->sync_pair == before);
	CU_ASSERT(g_ut_bdev_opens == opens + opened_closed);
	CU_ASSERT(g_ut_bdev_closes == closes + opened_closed);
}

static void
ut_lvol_sync_start_refusals(void)
{
	struct spdk_lvol *lvol = ut_sync_setup();
	struct lvol_sync_pair *pair;

	lvol->hublvol = true;
	ut_sync_refused(lvol, "sync_ns", 0, -EINVAL, 0);
	lvol->hublvol = false;

	ut_sync_refused(lvol, "sync_hub", 0xFFFF, -EINVAL, 0);

	g_sync_lvs.leader = false;
	ut_sync_refused(lvol, "sync_ns", 0, -EPERM, 0);
	g_sync_lvs.leader = true;

	ut_sync_refused(lvol, "no_such_bdev", 0, -ENODEV, 0);

	ut_remote_bdev_add(&g_sync_lvol_bdev);
	ut_sync_refused(lvol, "sync_lvol", 0, -EINVAL, 1);

	ut_sync_refused(lvol, "sync_bs512", 0, -EINVAL, 1);
	ut_sync_refused(lvol, "sync_bs512", 1, -EINVAL, 1);
	ut_sync_refused(lvol, "sync_cnt", 0, -EINVAL, 1);

	g_sync_lvol_bdev.blockcnt = SPDK_LVOL_HUB_DATA_ONLY;
	ut_sync_refused(lvol, "sync_hub", 1, -EINVAL, 1);
	g_sync_lvol_bdev.blockcnt = 1024;

	CU_ASSERT(vbdev_lvol_sync_start(lvol, "sync_ns", 0) == 0);
	pair = lvol->sync_pair;
	SPDK_CU_ASSERT_FATAL(pair != NULL);
	ut_sync_refused(lvol, "sync_hub", 1, -EEXIST, 0);
	ut_sync_refused(lvol, "sync_ns", 0, -EEXIST, 0);
	CU_ASSERT(lvol->sync_pair == pair);
	CU_ASSERT(spdk_bdev_desc_get_bdev(pair->desc) == &g_sync_ns_bdev);

	ut_sync_stop_and_poll(lvol);
	CU_ASSERT(g_ut_remote_channels == 0);
	ut_sync_teardown(lvol);
}

static void
ut_lvol_sync_stop_idle(void)
{
	struct spdk_lvol *lvol = ut_sync_setup();
	int closes, marker;

	CU_ASSERT(vbdev_lvol_sync_start(lvol, "sync_ns", 0) == 0);
	SPDK_CU_ASSERT_FATAL(lvol->sync_pair != NULL);
	closes = g_ut_bdev_closes;

	CU_ASSERT(vbdev_lvol_sync_stop(lvol, ut_sync_stop_done, &marker) == 0);
	/* new writes take the plain path at once ... */
	CU_ASSERT(lvol->sync_pair == NULL);
	/* ... but the pair is finished only after the walk over the threads */
	CU_ASSERT(g_sync_stop_calls == 0);
	CU_ASSERT(g_ut_bdev_closes == closes);

	poll_threads();
	CU_ASSERT(g_sync_stop_calls == 1);
	CU_ASSERT(g_sync_stop_rc == 0);
	CU_ASSERT(g_sync_stop_arg == &marker);
	CU_ASSERT(g_sync_stop_thread == g_ut_threads[0].thread);
	CU_ASSERT(g_sync_stop_closes == closes + 1);
	CU_ASSERT(g_ut_bdev_closes == closes + 1);
	CU_ASSERT(g_ut_bdev_close_thread == g_ut_threads[0].thread);
	poll_threads();
	CU_ASSERT(g_sync_stop_calls == 1);
	CU_ASSERT(g_ut_bdev_closes == closes + 1);

	/* the lvol can be mirrored again */
	CU_ASSERT(vbdev_lvol_sync_start(lvol, "sync_hub", 3) == 0);
	CU_ASSERT(lvol->sync_pair != NULL);
	ut_sync_stop_and_poll(lvol);

	/* not mirrored */
	closes = g_ut_bdev_closes;
	CU_ASSERT(vbdev_lvol_sync_stop(lvol, ut_sync_stop_done, NULL) == -ENOENT);
	poll_threads();
	CU_ASSERT(g_sync_stop_calls == 2);
	CU_ASSERT(g_ut_bdev_closes == closes);
	ut_sync_teardown(lvol);
}

static void
ut_lvol_sync_remove_event(void)
{
	struct spdk_lvol *lvol = ut_sync_setup();
	struct lvol_sync_pair *pair;
	int closes;

	CU_ASSERT(vbdev_lvol_sync_start(lvol, "sync_ns", 0) == 0);
	pair = lvol->sync_pair;
	SPDK_CU_ASSERT_FATAL(pair != NULL);
	closes = g_ut_bdev_closes;

	ut_remote_bdev_fire_remove(&g_sync_ns_bdev);
	poll_threads();
	CU_ASSERT(pair->remote_gone == true);
	CU_ASSERT(lvol->sync_pair == pair);
	CU_ASSERT(g_ut_bdev_closes == closes);
	CU_ASSERT(g_sync_stop_calls == 0);

	/* stop is what closes it */
	ut_sync_stop_and_poll(lvol);
	CU_ASSERT(g_ut_bdev_closes == closes + 1);
	ut_sync_teardown(lvol);
}

struct ut_json_buf {
	char	data[512];
	size_t	len;
};

static int
ut_json_buf_write(void *cb_ctx, const void *data, size_t size)
{
	struct ut_json_buf *buf = cb_ctx;

	if (size >= sizeof(buf->data) - buf->len) {
		return -1;
	}
	memcpy(buf->data + buf->len, data, size);
	buf->len += size;
	buf->data[buf->len] = '\0';
	return 0;
}

/* What vbdev_lvol_sync_dump_info_json adds inside an empty object, as compact JSON. */
static const char *
ut_sync_dump(struct spdk_lvol *lvol, struct ut_json_buf *buf)
{
	struct spdk_json_write_ctx *w;

	buf->len = 0;
	buf->data[0] = '\0';
	w = spdk_json_write_begin(ut_json_buf_write, buf, 0);
	SPDK_CU_ASSERT_FATAL(w != NULL);
	spdk_json_write_object_begin(w);
	vbdev_lvol_sync_dump_info_json(lvol, w);
	spdk_json_write_object_end(w);
	CU_ASSERT(spdk_json_write_end(w) == 0);
	return buf->data;
}

static void
ut_lvol_sync_dump_info_json(void)
{
	struct spdk_lvol *lvol = ut_sync_setup();
	struct ut_json_buf buf;

	/* not mirrored: no object */
	CU_ASSERT_STRING_EQUAL(ut_sync_dump(lvol, &buf), "{}");

	CU_ASSERT(vbdev_lvol_sync_start(lvol, "sync_ns", 0) == 0);
	CU_ASSERT_STRING_EQUAL(ut_sync_dump(lvol, &buf),
			       "{\"sync_replication\":{\"mode\":\"namespace\",\"remote_bdev\":\"sync_ns\","
			       "\"lvol_id\":0,\"remote_gone\":false,\"remote_errors\":0}}");
	ut_sync_stop_and_poll(lvol);
	CU_ASSERT_STRING_EQUAL(ut_sync_dump(lvol, &buf), "{}");

	/* the status fields follow the pair */
	CU_ASSERT(vbdev_lvol_sync_start(lvol, "sync_hub", 7) == 0);
	SPDK_CU_ASSERT_FATAL(lvol->sync_pair != NULL);
	ut_remote_bdev_fire_remove(&g_sync_hub_bdev);
	lvol->sync_pair->remote_errors = 3;
	CU_ASSERT_STRING_EQUAL(ut_sync_dump(lvol, &buf),
			       "{\"sync_replication\":{\"mode\":\"hublvol\",\"remote_bdev\":\"sync_hub\","
			       "\"lvol_id\":7,\"remote_gone\":true,\"remote_errors\":3}}");
	ut_sync_stop_and_poll(lvol);
	CU_ASSERT_STRING_EQUAL(ut_sync_dump(lvol, &buf), "{}");
	ut_sync_teardown(lvol);
}

/* Give the slot of the current thread a channel and n writes in flight, as the
 * write path does on a thread's first mirrored write. */
static struct lvol_sync_slot *
ut_sync_fill_slot(struct lvol_sync_pair *pair, uint32_t inflight)
{
	struct lvol_sync_slot *slot = &pair->slots[spdk_thread_get_id(spdk_get_thread())];

	slot->remote_ch = spdk_bdev_get_io_channel(pair->desc);
	SPDK_CU_ASSERT_FATAL(slot->remote_ch != NULL);
	__atomic_add_fetch(&pair->refs, 1, __ATOMIC_ACQ_REL);
	slot->inflight = inflight;
	return slot;
}

/* stop with writes in flight: the walk puts the channel of an idle thread, the
 * last write of a busy one puts its channel, and the remote bdev is closed (and
 * cb_fn called) on the thread that opened it, after the last of them. */
static void
ut_lvol_sync_stop_slot_drain(void)
{
	struct spdk_lvol *lvol = ut_sync_setup();
	struct lvol_sync_pair *pair;
	struct lvol_sync_slot *busy, *idle;
	int closes;

	CU_ASSERT(vbdev_lvol_sync_start(lvol, "sync_ns", 0) == 0);
	pair = lvol->sync_pair;
	SPDK_CU_ASSERT_FATAL(pair != NULL);
	closes = g_ut_bdev_closes;

	set_thread(1);
	busy = ut_sync_fill_slot(pair, 2);
	/* letting a slot go before stop keeps its channel */
	lvol_sync_slot_put(pair, busy);
	CU_ASSERT(busy->inflight == 1);
	CU_ASSERT(busy->remote_ch != NULL);
	set_thread(2);
	idle = ut_sync_fill_slot(pair, 0);
	poll_threads();
	CU_ASSERT(g_ut_remote_channels == 2);
	CU_ASSERT(pair->refs == 3);

	set_thread(0);
	CU_ASSERT(vbdev_lvol_sync_stop(lvol, ut_sync_stop_done, NULL) == 0);
	poll_threads();
	CU_ASSERT(busy->released == true);
	CU_ASSERT(idle->released == true);
	CU_ASSERT(idle->remote_ch == NULL);
	CU_ASSERT(busy->remote_ch != NULL);
	CU_ASSERT(g_ut_remote_channels == 1);
	CU_ASSERT(pair->refs == 1);
	CU_ASSERT(g_sync_stop_calls == 0);
	CU_ASSERT(g_ut_bdev_closes == closes);

	/* the busy thread's last write: the pair's last reference, dropped off its
	 * thread, so the finish is a message to thread 0 */
	set_thread(1);
	lvol_sync_slot_put(pair, busy);
	CU_ASSERT(g_sync_stop_calls == 0);
	CU_ASSERT(g_ut_bdev_closes == closes);
	poll_threads();
	CU_ASSERT(g_sync_stop_calls == 1);
	CU_ASSERT(g_sync_stop_thread == g_ut_threads[0].thread);
	CU_ASSERT(g_sync_stop_closes == closes + 1);
	CU_ASSERT(g_ut_bdev_closes == closes + 1);
	CU_ASSERT(g_ut_bdev_close_thread == g_ut_threads[0].thread);
	CU_ASSERT(g_ut_remote_channels == 0);
	ut_sync_teardown(lvol);
}

/* --- synchronous replication: the write path ------------------------------ */

/* Reset shared fakes so each test controls its own callback ordering and call counts. */
static void
ut_sync_io_fakes_reset(void)
{
	memset(&g_ut_rio, 0, sizeof(g_ut_rio));
	g_ut_rio_rc = 0;
	g_ut_rio_inline = false;
	g_ut_rio_inline_success = true;
	g_ut_blob_writev_calls = 0;
	g_ut_blob_wz_calls = 0;
	g_ut_blob_unmap_calls = 0;
	g_ut_blob_readv_calls = 0;
	g_ut_blob_rc = 0;
	g_ut_blob_keep = false;
	g_ut_blob_cb = NULL;
	g_ut_blob_cb_arg = NULL;
	memset(&g_ut_blob_expect, 0, sizeof(g_ut_blob_expect));
	memset(&g_ut_alloc, 0, sizeof(g_ut_alloc));
	g_ut_get_buf_inline = false;
	g_ut_remote_ch_null = false;
	g_ut_io_completes = 0;
	g_lvs_queued_failed_io_calls = 0;
	g_ch = NULL;
}

/* the payload of the sync tests' writes, and the lvol's channel they run on */
static uint8_t g_sync_buf[8 * 4096];
static struct iovec g_sync_iov = { .iov_base = g_sync_buf, .iov_len = sizeof(g_sync_buf) };
#define UT_SYNC_LOCAL_CH ((struct spdk_io_channel *)0x10)

/* A bdev_io of the source lvol's bdev. The blob fakes compare their channel with
 * g_ch and their offset, length and iov with g_io, so it becomes g_io; all IOs of
 * a test use the same range and payload. */
static struct spdk_bdev_io *
ut_sync_io_alloc(void)
{
	struct spdk_bdev_io *io = calloc(1, sizeof(*io) + vbdev_lvs_get_ctx_size());

	SPDK_CU_ASSERT_FATAL(io != NULL);
	io->bdev = &g_sync_lvol_bdev;
	io->u.bdev.offset_blocks = 100;
	io->u.bdev.num_blocks = 8;
	io->u.bdev.iovs = &g_sync_iov;
	io->u.bdev.iovcnt = 1;
	g_io = io;
	g_ch = UT_SYNC_LOCAL_CH;
	return io;
}

/* Through the real dispatch, so current_io_t is counted as in production. */
static void
ut_sync_submit(struct spdk_bdev_io *io, uint8_t type)
{
	io->type = type;
	io->internal.status = SPDK_BDEV_IO_STATUS_PENDING;
	vbdev_lvol_submit_request(g_ch, io);
}

static void
ut_sync_expect_pending(struct spdk_bdev_io *io, int completes)
{
	CU_ASSERT(io->internal.status == SPDK_BDEV_IO_STATUS_PENDING);
	CU_ASSERT(g_ut_io_completes == completes);
}

static void
ut_sync_expect_done(struct spdk_bdev_io *io, int completes, enum spdk_bdev_io_status status)
{
	CU_ASSERT(io->internal.status == status);
	CU_ASSERT(g_ut_io_completes == completes + 1);
}

/* After an IO is done: the lvstore's IO count and the slot's in-flight count
 * are back where they started (slot NULL: a thread without one). */
static void
ut_sync_expect_settled(uint64_t io_t, struct lvol_sync_slot *slot)
{
	CU_ASSERT(g_sync_lvs.current_io_t == io_t);
	if (slot != NULL) {
		CU_ASSERT(slot->inflight == 0);
	}
}

struct ut_sync_counts {
	int	lw, lwz, lu, lr;	/* local: blob writev_ext, write_zeroes, unmap, readv_ext */
	int	rw, rwz, ru, rr;	/* remote: bdev writev, write_zeroes, unmap, readv */
};

static void
ut_sync_counts_get(struct ut_sync_counts *c)
{
	c->lw = g_ut_blob_writev_calls;
	c->lwz = g_ut_blob_wz_calls;
	c->lu = g_ut_blob_unmap_calls;
	c->lr = g_ut_blob_readv_calls;
	c->rw = g_ut_rio.writev_calls;
	c->rwz = g_ut_rio.wz_calls;
	c->ru = g_ut_rio.unmap_calls;
	c->rr = g_ut_rio.readv_calls;
}

/* Since b: `local` calls of type's blob fake, `remote` of its bdev fake, and no
 * call of any other. */
static void
ut_sync_counts_expect(const struct ut_sync_counts *b, uint8_t type, int local, int remote)
{
	struct ut_sync_counts a;

	ut_sync_counts_get(&a);
	CU_ASSERT(a.lw == b->lw + (type == SPDK_BDEV_IO_TYPE_WRITE ? local : 0));
	CU_ASSERT(a.lwz == b->lwz + (type == SPDK_BDEV_IO_TYPE_WRITE_ZEROES ? local : 0));
	CU_ASSERT(a.lu == b->lu + (type == SPDK_BDEV_IO_TYPE_UNMAP ? local : 0));
	CU_ASSERT(a.lr == b->lr + (type == SPDK_BDEV_IO_TYPE_READ ? local : 0));
	CU_ASSERT(a.rw == b->rw + (type == SPDK_BDEV_IO_TYPE_WRITE ? remote : 0));
	CU_ASSERT(a.rwz == b->rwz + (type == SPDK_BDEV_IO_TYPE_WRITE_ZEROES ? remote : 0));
	CU_ASSERT(a.ru == b->ru + (type == SPDK_BDEV_IO_TYPE_UNMAP ? remote : 0));
	CU_ASSERT(a.rr == b->rr + (type == SPDK_BDEV_IO_TYPE_READ ? remote : 0));
}

static struct lvol_sync_slot *
ut_sync_this_slot(struct lvol_sync_pair *pair)
{
	return &pair->slots[spdk_thread_get_id(spdk_get_thread())];
}

/* W, WZ and UNMAP reach both legs and complete once, when both did, in either
 * order; READ and an lvol that is not mirrored stay local; a thread takes the
 * remote channel once and keeps it. */
static void
ut_lvol_sync_write_success(void)
{
	static const uint8_t types[] = {
		SPDK_BDEV_IO_TYPE_WRITE, SPDK_BDEV_IO_TYPE_WRITE_ZEROES, SPDK_BDEV_IO_TYPE_UNMAP
	};
	struct spdk_lvol *lvol = ut_sync_setup();
	struct lvol_sync_pair *pair;
	struct lvol_sync_slot *slot;
	struct spdk_io_channel *ch0;
	struct ut_sync_counts b;
	struct spdk_bdev_io *io;
	uint64_t io_t;
	int i, c, ch_calls;

	lvol->leader = true;
	ut_sync_io_fakes_reset();
	io = ut_sync_io_alloc();

	/* not mirrored: the blob only */
	ut_sync_counts_get(&b);
	c = g_ut_io_completes;
	ut_sync_submit(io, SPDK_BDEV_IO_TYPE_WRITE);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_SUCCESS);
	ut_sync_counts_expect(&b, SPDK_BDEV_IO_TYPE_WRITE, 1, 0);

	CU_ASSERT(vbdev_lvol_sync_start(lvol, "sync_ns", 0) == 0);
	pair = lvol->sync_pair;
	SPDK_CU_ASSERT_FATAL(pair != NULL);
	slot = ut_sync_this_slot(pair);
	io_t = g_sync_lvs.current_io_t;
	ch_calls = g_ut_remote_get_ch_calls;

	for (i = 0; i < (int)SPDK_COUNTOF(types); i++) {
		/* local first: the blob completes inline, the remote leg later */
		ut_sync_counts_get(&b);
		c = g_ut_io_completes;
		ut_sync_submit(io, types[i]);
		ut_sync_counts_expect(&b, types[i], 1, 1);
		CU_ASSERT(g_ut_rio.desc == pair->desc);
		CU_ASSERT(g_ut_rio.ch == slot->remote_ch);
		CU_ASSERT(g_ut_rio.ch != NULL);
		CU_ASSERT(g_ut_rio.ch != UT_SYNC_LOCAL_CH);
		CU_ASSERT(g_ut_rio.offset == 100);
		CU_ASSERT(g_ut_rio.num_blocks == 8);
		if (types[i] == SPDK_BDEV_IO_TYPE_WRITE) {
			CU_ASSERT(g_ut_rio.iov == &g_sync_iov);
			CU_ASSERT(g_ut_rio.iovcnt == 1);
		}
		CU_ASSERT(slot->inflight == 1);
		ut_sync_expect_pending(io, c);
		ut_rio_complete(true);
		ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_SUCCESS);
		ut_sync_expect_settled(io_t, slot);

		/* remote first: the remote leg completes inline, the blob later */
		g_ut_rio_inline = true;
		g_ut_blob_keep = true;
		ut_sync_counts_get(&b);
		c = g_ut_io_completes;
		ut_sync_submit(io, types[i]);
		ut_sync_counts_expect(&b, types[i], 1, 1);
		ut_sync_expect_pending(io, c);
		ut_blob_complete(0);
		ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_SUCCESS);
		ut_sync_expect_settled(io_t, slot);

		/* both inline: done before the submit returns */
		g_ut_blob_keep = false;
		c = g_ut_io_completes;
		ut_sync_submit(io, types[i]);
		ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_SUCCESS);
		ut_sync_expect_settled(io_t, slot);
		g_ut_rio_inline = false;
	}
	CU_ASSERT(slot->inflight == 0);
	CU_ASSERT(g_sync_lvs.current_io_t == io_t);
	CU_ASSERT(pair->remote_errors == 0);
	/* one channel for all of this thread's writes */
	CU_ASSERT(g_ut_remote_get_ch_calls == ch_calls + 1);
	ch0 = slot->remote_ch;

	/* a READ stays local */
	g_ut_get_buf_inline = true;
	ut_sync_counts_get(&b);
	c = g_ut_io_completes;
	ut_sync_submit(io, SPDK_BDEV_IO_TYPE_READ);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_SUCCESS);
	ut_sync_counts_expect(&b, SPDK_BDEV_IO_TYPE_READ, 1, 0);
	CU_ASSERT(g_sync_lvs.current_io_t == io_t);
	g_ut_get_buf_inline = false;

	/* another thread takes a channel of its own */
	set_thread(1);
	c = g_ut_io_completes;
	ut_sync_submit(io, SPDK_BDEV_IO_TYPE_WRITE);
	CU_ASSERT(g_ut_rio.ch == ut_sync_this_slot(pair)->remote_ch);
	CU_ASSERT(g_ut_rio.ch != NULL);
	CU_ASSERT(g_ut_rio.ch != ch0);
	ut_rio_complete(true);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_SUCCESS);
	CU_ASSERT(g_ut_remote_get_ch_calls == ch_calls + 2);
	poll_threads();
	CU_ASSERT(g_ut_remote_channels == 2);

	set_thread(0);
	ut_sync_stop_and_poll(lvol);
	CU_ASSERT(g_ut_remote_channels == 0);
	CU_ASSERT(g_sync_lvs.current_io_t == io_t);
	free(io);
	g_io = NULL;
	ut_sync_io_fakes_reset();
	ut_sync_teardown(lvol);
}

/* A remote failure fails the host IO without the leader-loss handling and is
 * counted; a local failure is handled as without a mirror; a remote leg that
 * cannot be sent fails the IO before the blob is touched. */
static void
ut_lvol_sync_write_failures(void)
{
	static const int submit_rcs[] = { -EIO, -ENOMEM };
	struct spdk_lvol *lvol = ut_sync_setup();
	struct lvol_sync_pair *pair;
	struct lvol_sync_slot *slot0, *slot1;
	struct ut_sync_counts b;
	struct spdk_bdev_io *io;
	uint64_t io_t;
	uint32_t refs;
	int i, c, ch_calls;

	lvol->leader = true;
	ut_sync_io_fakes_reset();
	io = ut_sync_io_alloc();
	CU_ASSERT(vbdev_lvol_sync_start(lvol, "sync_ns", 0) == 0);
	pair = lvol->sync_pair;
	SPDK_CU_ASSERT_FATAL(pair != NULL);
	slot0 = ut_sync_this_slot(pair);
	io_t = g_sync_lvs.current_io_t;

	/* the remote leg fails, the local one succeeds */
	c = g_ut_io_completes;
	ut_sync_submit(io, SPDK_BDEV_IO_TYPE_WRITE);
	ut_sync_expect_pending(io, c);
	ut_rio_complete(false);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_FAILED);
	ut_sync_expect_settled(io_t, slot0);
	CU_ASSERT(pair->remote_errors == 1);
	CU_ASSERT(g_lvs_queued_failed_io_calls == 0);

	/* the same context succeeds next: nothing of the failure is left in it */
	c = g_ut_io_completes;
	ut_sync_submit(io, SPDK_BDEV_IO_TYPE_WRITE);
	ut_rio_complete(true);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_SUCCESS);
	ut_sync_expect_settled(io_t, slot0);
	CU_ASSERT(pair->remote_errors == 1);

	/* a local failure takes lvol_op_comp's error path, whatever the remote did */
	g_ut_blob_rc = -EIO;
	c = g_ut_io_completes;
	ut_sync_submit(io, SPDK_BDEV_IO_TYPE_WRITE_ZEROES);
	ut_sync_expect_pending(io, c);
	ut_rio_complete(true);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_FAILED);
	ut_sync_expect_settled(io_t, slot0);
	CU_ASSERT(g_lvs_queued_failed_io_calls == 1);
	CU_ASSERT(pair->remote_errors == 1);
	c = g_ut_io_completes;
	ut_sync_submit(io, SPDK_BDEV_IO_TYPE_UNMAP);
	ut_sync_expect_pending(io, c);
	ut_rio_complete(false);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_FAILED);
	ut_sync_expect_settled(io_t, slot0);
	CU_ASSERT(g_lvs_queued_failed_io_calls == 2);
	CU_ASSERT(pair->remote_errors == 1);
	g_ut_blob_rc = 0;

	/* the remote submit fails: -ENOMEM too is a plain failure, nothing is parked */
	for (i = 0; i < (int)SPDK_COUNTOF(submit_rcs); i++) {
		g_ut_rio_rc = submit_rcs[i];
		ut_sync_counts_get(&b);
		c = g_ut_io_completes;
		ut_sync_submit(io, SPDK_BDEV_IO_TYPE_WRITE);
		ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_FAILED);
		ut_sync_expect_settled(io_t, slot0);
		ut_sync_counts_expect(&b, SPDK_BDEV_IO_TYPE_WRITE, 0, 1);
		CU_ASSERT(pair->remote_errors == (uint64_t)(2 + i));
	}
	g_ut_rio_rc = 0;
	CU_ASSERT(g_lvs_queued_failed_io_calls == 2);

	/* a thread beyond the slot limit (UT thread 3, id 4) */
	set_thread(3);
	ut_sync_counts_get(&b);
	c = g_ut_io_completes;
	ut_sync_submit(io, SPDK_BDEV_IO_TYPE_WRITE);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_FAILED);
	ut_sync_expect_settled(io_t, NULL);
	ut_sync_counts_expect(&b, SPDK_BDEV_IO_TYPE_WRITE, 0, 0);
	CU_ASSERT(pair->remote_errors == 4);

	/* no channel for the thread: nothing is cached, its next write tries again */
	set_thread(1);
	slot1 = ut_sync_this_slot(pair);
	refs = pair->refs;
	ch_calls = g_ut_remote_get_ch_calls;
	g_ut_remote_ch_null = true;
	ut_sync_counts_get(&b);
	c = g_ut_io_completes;
	ut_sync_submit(io, SPDK_BDEV_IO_TYPE_WRITE);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_FAILED);
	ut_sync_expect_settled(io_t, slot1);
	ut_sync_counts_expect(&b, SPDK_BDEV_IO_TYPE_WRITE, 0, 0);
	CU_ASSERT(pair->remote_errors == 5);
	CU_ASSERT(slot1->remote_ch == NULL);
	CU_ASSERT(pair->refs == refs);
	g_ut_remote_ch_null = false;
	c = g_ut_io_completes;
	ut_sync_submit(io, SPDK_BDEV_IO_TYPE_WRITE);
	ut_rio_complete(true);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_SUCCESS);
	ut_sync_expect_settled(io_t, slot1);
	CU_ASSERT(g_ut_remote_get_ch_calls == ch_calls + 2);
	CU_ASSERT(slot1->remote_ch != NULL);
	CU_ASSERT(pair->refs == refs + 1);
	CU_ASSERT(pair->remote_errors == 5);

	/* the remote bdev was removed */
	set_thread(0);
	ut_remote_bdev_fire_remove(&g_sync_ns_bdev);
	ut_sync_counts_get(&b);
	c = g_ut_io_completes;
	ut_sync_submit(io, SPDK_BDEV_IO_TYPE_UNMAP);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_FAILED);
	ut_sync_expect_settled(io_t, slot0);
	ut_sync_counts_expect(&b, SPDK_BDEV_IO_TYPE_UNMAP, 0, 0);
	CU_ASSERT(pair->remote_errors == 6);

	CU_ASSERT(g_lvs_queued_failed_io_calls == 2);
	ut_sync_stop_and_poll(lvol);
	CU_ASSERT(g_ut_remote_channels == 0);
	free(io);
	g_io = NULL;
	ut_sync_io_fakes_reset();
	ut_sync_teardown(lvol);
}

/* stop with mirrored writes in flight: it answers only after the last of them,
 * writes submitted meanwhile stay local, and each thread's channel is put by the
 * walk when idle or by its last write. */
static void
ut_lvol_sync_stop_under_io(void)
{
	struct spdk_lvol *lvol = ut_sync_setup();
	struct lvol_sync_pair *pair;
	struct lvol_sync_slot *slot0, *slot1, *slot2;
	struct ut_sync_counts b;
	struct spdk_bdev_io *io, *io2;
	uint64_t io_t;
	int c, closes;

	lvol->leader = true;
	ut_sync_io_fakes_reset();
	io2 = ut_sync_io_alloc();
	io = ut_sync_io_alloc();
	io_t = g_sync_lvs.current_io_t;

	/* one write outstanding on the thread stop runs on */
	CU_ASSERT(vbdev_lvol_sync_start(lvol, "sync_ns", 0) == 0);
	pair = lvol->sync_pair;
	SPDK_CU_ASSERT_FATAL(pair != NULL);
	slot0 = ut_sync_this_slot(pair);
	closes = g_ut_bdev_closes;
	c = g_ut_io_completes;
	ut_sync_submit(io, SPDK_BDEV_IO_TYPE_WRITE);
	ut_sync_expect_pending(io, c);

	CU_ASSERT(vbdev_lvol_sync_stop(lvol, ut_sync_stop_done, NULL) == 0);
	poll_threads();
	CU_ASSERT(g_sync_stop_calls == 0);
	CU_ASSERT(g_ut_bdev_closes == closes);
	CU_ASSERT(slot0->released == true);
	CU_ASSERT(slot0->remote_ch != NULL);
	CU_ASSERT(g_ut_remote_channels == 1);

	/* a write meanwhile takes the plain path */
	g_io = io2;
	ut_sync_counts_get(&b);
	c = g_ut_io_completes;
	ut_sync_submit(io2, SPDK_BDEV_IO_TYPE_WRITE);
	ut_sync_expect_done(io2, c, SPDK_BDEV_IO_STATUS_SUCCESS);
	ut_sync_counts_expect(&b, SPDK_BDEV_IO_TYPE_WRITE, 1, 0);
	CU_ASSERT(io->internal.status == SPDK_BDEV_IO_STATUS_PENDING);

	/* the outstanding remote leg completes: on the owner thread the last
	 * reference finishes the pair (and frees it) inline */
	g_io = io;
	c = g_ut_io_completes;
	ut_rio_complete(true);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_SUCCESS);
	CU_ASSERT(g_sync_stop_calls == 1);
	CU_ASSERT(g_sync_stop_closes == closes + 1);
	CU_ASSERT(g_ut_bdev_closes == closes + 1);
	poll_threads();
	CU_ASSERT(g_ut_remote_channels == 0);
	CU_ASSERT(g_sync_stop_calls == 1);
	CU_ASSERT(g_ut_bdev_closes == closes + 1);

	/* two threads: thread 1 idle with a channel, thread 2 with a write out */
	CU_ASSERT(vbdev_lvol_sync_start(lvol, "sync_ns", 0) == 0);
	pair = lvol->sync_pair;
	SPDK_CU_ASSERT_FATAL(pair != NULL);
	closes = g_ut_bdev_closes;
	set_thread(1);
	slot1 = ut_sync_this_slot(pair);
	c = g_ut_io_completes;
	ut_sync_submit(io, SPDK_BDEV_IO_TYPE_WRITE);
	ut_rio_complete(true);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_SUCCESS);
	set_thread(2);
	slot2 = ut_sync_this_slot(pair);
	g_io = io2;
	c = g_ut_io_completes;
	ut_sync_submit(io2, SPDK_BDEV_IO_TYPE_WRITE);
	ut_sync_expect_pending(io2, c);
	poll_threads();
	CU_ASSERT(g_ut_remote_channels == 2);

	set_thread(0);
	CU_ASSERT(vbdev_lvol_sync_stop(lvol, ut_sync_stop_done, NULL) == 0);
	poll_threads();
	CU_ASSERT(slot1->remote_ch == NULL);
	CU_ASSERT(slot2->remote_ch != NULL);
	CU_ASSERT(g_ut_remote_channels == 1);
	CU_ASSERT(g_sync_stop_calls == 1);
	CU_ASSERT(g_ut_bdev_closes == closes);

	/* thread 2's last write: off the owner thread, the finish is a message */
	set_thread(2);
	ut_rio_complete(true);
	ut_sync_expect_done(io2, c, SPDK_BDEV_IO_STATUS_SUCCESS);
	CU_ASSERT(slot2->remote_ch == NULL);
	CU_ASSERT(g_sync_stop_calls == 1);
	CU_ASSERT(g_ut_bdev_closes == closes);
	poll_threads();
	CU_ASSERT(g_sync_stop_calls == 2);
	CU_ASSERT(g_sync_stop_thread == g_ut_threads[0].thread);
	CU_ASSERT(g_ut_bdev_closes == closes + 1);
	CU_ASSERT(g_ut_bdev_close_thread == g_ut_threads[0].thread);
	CU_ASSERT(g_ut_remote_channels == 0);

	set_thread(0);
	CU_ASSERT(g_sync_lvs.current_io_t == io_t);
	free(io);
	free(io2);
	g_io = NULL;
	ut_sync_io_fakes_reset();
	ut_sync_teardown(lvol);
}

/* What the stop callback saw of the last write; the pair is its cb_arg and is
 * freed right after the callback returns. */
static struct spdk_bdev_io *g_sync_check_io;
static enum spdk_bdev_io_status g_sync_check_status;
static int g_sync_check_completes;
static uint64_t g_sync_check_errors;
static bool g_sync_check_ch_put;

static void
ut_sync_stop_check_io(void *cb_arg, int rc)
{
	struct lvol_sync_pair *pair = cb_arg;

	ut_sync_stop_done(cb_arg, rc);
	g_sync_check_status = g_sync_check_io->internal.status;
	g_sync_check_completes = g_ut_io_completes;
	g_sync_check_errors = pair->remote_errors;
	g_sync_check_ch_put = ut_sync_this_slot(pair)->remote_ch == NULL;
}

/* The last write of a stopped pair fails remotely on the owner thread: letting
 * its slot go finishes the pair inline, after the host IO was completed and the
 * failure counted (the order lvol_sync_leg_done keeps). */
static void
ut_lvol_sync_last_write_fails_after_stop(void)
{
	struct spdk_lvol *lvol = ut_sync_setup();
	struct lvol_sync_pair *pair;
	struct spdk_bdev_io *io;
	uint64_t io_t;
	int c;

	lvol->leader = true;
	ut_sync_io_fakes_reset();
	io = ut_sync_io_alloc();
	io_t = g_sync_lvs.current_io_t;
	CU_ASSERT(vbdev_lvol_sync_start(lvol, "sync_ns", 0) == 0);
	pair = lvol->sync_pair;
	SPDK_CU_ASSERT_FATAL(pair != NULL);

	c = g_ut_io_completes;
	ut_sync_submit(io, SPDK_BDEV_IO_TYPE_WRITE);
	ut_sync_expect_pending(io, c);
	g_sync_check_io = io;
	g_sync_check_status = SPDK_BDEV_IO_STATUS_PENDING;
	g_sync_check_completes = -1;
	g_sync_check_errors = 0;
	g_sync_check_ch_put = false;
	CU_ASSERT(vbdev_lvol_sync_stop(lvol, ut_sync_stop_check_io, pair) == 0);
	poll_threads();
	/* the pair must still be alive: the kept callback leads to it */
	SPDK_CU_ASSERT_FATAL(g_sync_stop_calls == 0);

	ut_rio_complete(false);
	/* no poll: the stop callback ran inside the remote completion */
	CU_ASSERT(g_sync_stop_calls == 1);
	CU_ASSERT(g_sync_check_status == SPDK_BDEV_IO_STATUS_FAILED);
	CU_ASSERT(g_sync_check_completes == c + 1);
	CU_ASSERT(g_sync_check_errors == 1);
	CU_ASSERT(g_sync_check_ch_put == true);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_FAILED);
	CU_ASSERT(g_lvs_queued_failed_io_calls == 0);

	poll_threads();
	CU_ASSERT(g_sync_stop_calls == 1);
	CU_ASSERT(g_ut_remote_channels == 0);
	CU_ASSERT(g_sync_lvs.current_io_t == io_t);
	free(io);
	g_io = NULL;
	ut_sync_io_fakes_reset();
	ut_sync_teardown(lvol);
}

/* --- synchronous replication: hublvol mode ------------------------------- */

/* In hublvol mode the remote offset carries the target's map id in bits 48..63;
 * a write also carries the data-only bit, write-zeroes and unmap do not (their
 * receivers would take it for part of the offset). The local leg keeps the
 * source's offset. */
static void
ut_lvol_sync_hublvol_offsets(void)
{
	static const uint8_t types[] = {
		SPDK_BDEV_IO_TYPE_WRITE, SPDK_BDEV_IO_TYPE_WRITE_ZEROES, SPDK_BDEV_IO_TYPE_UNMAP
	};
	const uint64_t base = 0x1234ULL << 48;
	struct spdk_lvol *lvol = ut_sync_setup();
	struct lvol_sync_pair *pair;
	struct ut_sync_counts b;
	struct spdk_bdev_io *io;
	uint64_t io_t;
	int i, c;

	lvol->leader = true;
	ut_sync_io_fakes_reset();
	io = ut_sync_io_alloc();
	/* fixed, so a local leg sent at an encoded offset cannot pass */
	g_ut_blob_expect.set = true;
	g_ut_blob_expect.blob = NULL;
	g_ut_blob_expect.channel = UT_SYNC_LOCAL_CH;
	g_ut_blob_expect.offset = 100;

	CU_ASSERT(vbdev_lvol_sync_start(lvol, "sync_hub", 0x1234) == 0);
	pair = lvol->sync_pair;
	SPDK_CU_ASSERT_FATAL(pair != NULL);
	io_t = g_sync_lvs.current_io_t;
	g_ut_rio_inline = true;

	for (i = 0; i < (int)SPDK_COUNTOF(types); i++) {
		ut_sync_counts_get(&b);
		c = g_ut_io_completes;
		ut_sync_submit(io, types[i]);
		ut_sync_counts_expect(&b, types[i], 1, 1);
		CU_ASSERT(g_ut_rio.desc == pair->desc);
		if (types[i] == SPDK_BDEV_IO_TYPE_WRITE) {
			CU_ASSERT(g_ut_rio.offset == (base | SPDK_LVOL_HUB_DATA_ONLY | 100));
		} else {
			CU_ASSERT(g_ut_rio.offset == (base | 100));
		}
		CU_ASSERT(g_ut_rio.num_blocks == 8);
		CU_ASSERT(io->u.bdev.offset_blocks == 100);
		ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_SUCCESS);
		ut_sync_expect_settled(io_t, ut_sync_this_slot(pair));
	}
	CU_ASSERT(pair->remote_errors == 0);

	ut_sync_stop_and_poll(lvol);
	free(io);
	g_io = NULL;
	ut_sync_io_fakes_reset();
	ut_sync_teardown(lvol);
}

/* The receiver: a leader lvstore with a hublvol and the lvol of map id 3 it
 * serves, which has a blob of its own (the tests' other lvols have none). */
#define UT_HUBRX_MAP_ID	3ULL
#define UT_HUBRX_BLOB	((struct spdk_blob *)0x1)

static struct {
	struct spdk_lvol_store	lvs;
	struct spdk_lvol	hub;
	struct spdk_lvol	target;
	struct spdk_bdev	hub_bdev;
} g_hubrx;

/* A write of num_blocks on the hublvol's bdev; the blob fakes expect the
 * target's blob on the hub IO's channel. */
static struct spdk_bdev_io *
ut_hubrx_setup(uint64_t num_blocks, struct iovec *iov)
{
	struct spdk_bdev_io *io;

	set_thread(0);
	memset(&g_hubrx, 0, sizeof(g_hubrx));
	g_hubrx.lvs.leader = true;
	g_hubrx.lvs.node_role = NODE_PRIMARY;
	g_hubrx.hub.lvol_store = &g_hubrx.lvs;
	g_hubrx.hub.hublvol = true;
	g_hubrx.hub.leader = true;
	g_hubrx.hub.bdev = &g_hubrx.hub_bdev;
	g_hubrx.target.lvol_store = &g_hubrx.lvs;
	g_hubrx.target.leader = true;
	g_hubrx.target.blob = UT_HUBRX_BLOB;
	g_hubrx.target.blob_id = 9;
	g_hubrx.target.map_id = UT_HUBRX_MAP_ID;
	g_hubrx.lvs.lvol_map.lvol[UT_HUBRX_MAP_ID] = &g_hubrx.target;
	ut_sync_bdev_init(&g_hubrx.hub_bdev, "hubrx_hub", 4096, UINT64_MAX);
	g_hubrx.hub_bdev.ctxt = &g_hubrx.hub;

	ut_sync_io_fakes_reset();
	io = calloc(1, sizeof(*io) + vbdev_lvs_get_ctx_size());
	SPDK_CU_ASSERT_FATAL(io != NULL);
	io->bdev = &g_hubrx.hub_bdev;
	io->u.bdev.num_blocks = num_blocks;
	io->u.bdev.iovs = iov;
	io->u.bdev.iovcnt = 1;
	g_io = io;
	g_ch = UT_SYNC_LOCAL_CH;
	g_ut_blob_expect.set = true;
	g_ut_blob_expect.blob = UT_HUBRX_BLOB;
	g_ut_blob_expect.channel = UT_SYNC_LOCAL_CH;
	return io;
}

/* A write to the target lvol at offset (the low 48 bits, as the source sends
 * them), through the real dispatch. */
static void
ut_hubrx_submit(struct spdk_bdev_io *io, uint64_t offset)
{
	io->u.bdev.offset_blocks = (UT_HUBRX_MAP_ID << 48) | offset;
	ut_sync_submit(io, SPDK_BDEV_IO_TYPE_WRITE);
}

static void
ut_hubrx_teardown(struct spdk_bdev_io *io)
{
	free(io);
	g_io = NULL;
	ut_sync_io_fakes_reset();
}

/* Flagged and ordinary writes both use the decoded blob offset. A blob
 * failure on a flagged write takes the receiver's ordinary error path. */
static void
ut_lvol_hub_data_only_write(void)
{
	struct spdk_bdev_io *io = ut_hubrx_setup(8, &g_sync_iov);
	int c, w, q;

	g_ut_blob_expect.offset = 100;

	c = g_ut_io_completes;
	w = g_ut_blob_writev_calls;
	ut_hubrx_submit(io, SPDK_LVOL_HUB_DATA_ONLY | 100);
	CU_ASSERT(g_ut_blob_writev_calls == w + 1);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_SUCCESS);
	CU_ASSERT(g_hubrx.lvs.current_io_t == 0);

	c = g_ut_io_completes;
	w = g_ut_blob_writev_calls;
	ut_hubrx_submit(io, 100);
	CU_ASSERT(g_ut_blob_writev_calls == w + 1);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_SUCCESS);
	CU_ASSERT(g_hubrx.lvs.current_io_t == 0);

	g_ut_blob_rc = -EIO;
	c = g_ut_io_completes;
	w = g_ut_blob_writev_calls;
	q = g_lvs_queued_failed_io_calls;
	ut_hubrx_submit(io, SPDK_LVOL_HUB_DATA_ONLY | 100);
	CU_ASSERT(g_ut_blob_writev_calls == w + 1);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_FAILED);
	CU_ASSERT(g_lvs_queued_failed_io_calls == q + 1);
	CU_ASSERT(g_hubrx.lvs.current_io_t == 0);

	ut_hubrx_teardown(io);
}

/* A 32 KiB write at offset 0 whose payload is a valid transfer command: written
 * as data with the data-only bit, executed as the command without it. */
static void
ut_lvol_hub_data_only_xfer_cmd(void)
{
	struct spdk_lvol_xfer_cmd_hdr *cmd = calloc(1, SPDK_LVOL_XFER_CMD_SIZE);
	struct iovec iov = { .iov_base = cmd, .iov_len = SPDK_LVOL_XFER_CMD_SIZE };
	struct spdk_bdev_io *io;
	int c, w;

	SPDK_CU_ASSERT_FATAL(cmd != NULL);
	cmd->magic = SPDK_LVOL_XFER_CMD_MAGIC;
	snprintf(cmd->name, sizeof(cmd->name), "%s", SPDK_LVOL_XFER_CMD_NAME);
	cmd->version = SPDK_LVOL_XFER_CMD_VERSION;
	cmd->type = SPDK_LVOL_XFER_CMD_ALLOC_CLUSTERS;
	cmd->count = 1;
	cmd->entries[0] = 5;
	io = ut_hubrx_setup(SPDK_LVOL_XFER_CMD_BLOCKS, &iov);
	g_ut_blob_expect.offset = 0;
	/* also for the flagged write: if it is taken for a command, the test fails
	 * on the counts below instead of sending a message to a NULL thread */
	MOCK_SET(spdk_bs_get_md_thread, g_ut_threads[1].thread);

	c = g_ut_io_completes;
	w = g_ut_blob_writev_calls;
	ut_hubrx_submit(io, SPDK_LVOL_HUB_DATA_ONLY);
	poll_threads();
	CU_ASSERT(g_ut_alloc.calls == 0);
	CU_ASSERT(g_ut_blob_writev_calls == w + 1);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_SUCCESS);
	CU_ASSERT(g_hubrx.lvs.current_io_t == 0);

	c = g_ut_io_completes;
	w = g_ut_blob_writev_calls;
	ut_hubrx_submit(io, 0);
	poll_threads();
	CU_ASSERT(g_ut_alloc.calls == 1);
	CU_ASSERT(g_ut_alloc.blob == UT_HUBRX_BLOB);
	CU_ASSERT(g_ut_alloc.count == 1);
	CU_ASSERT(g_ut_alloc.first == 5);
	CU_ASSERT(g_ut_blob_writev_calls == w);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_SUCCESS);
	CU_ASSERT(g_hubrx.lvs.current_io_t == 0);

	MOCK_CLEAR_P(spdk_bs_get_md_thread);
	ut_hubrx_teardown(io);
	free(cmd);
}

/* A one-block write at offset 0 carrying the migration-completed signal to an
 * lvol being migrated: written as data with the data-only bit, taken as the
 * signal without it. */
static void
ut_lvol_hub_data_only_migration(void)
{
	char *sig = calloc(1, 4096);
	struct iovec iov = { .iov_base = sig, .iov_len = 4096 };
	struct spdk_bdev_io *io;
	int c, w;

	SPDK_CU_ASSERT_FATAL(sig != NULL);
	snprintf(sig, 4096, "transfer_task_completed:none");
	io = ut_hubrx_setup(1, &iov);
	g_ut_blob_expect.offset = 0;
	MOCK_SET(spdk_bs_get_md_thread, g_ut_threads[1].thread);

	g_hubrx.target.migration_flag = true;
	c = g_ut_io_completes;
	w = g_ut_blob_writev_calls;
	ut_hubrx_submit(io, SPDK_LVOL_HUB_DATA_ONLY);
	poll_threads();
	CU_ASSERT(g_ut_blob_writev_calls == w + 1);
	CU_ASSERT(g_hubrx.target.migration_flag == true);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_SUCCESS);
	CU_ASSERT(g_hubrx.lvs.current_io_t == 0);

	g_hubrx.target.migration_flag = true;
	c = g_ut_io_completes;
	w = g_ut_blob_writev_calls;
	ut_hubrx_submit(io, 0);
	poll_threads();
	CU_ASSERT(g_ut_blob_writev_calls == w);
	CU_ASSERT(g_hubrx.target.migration_flag == false);
	ut_sync_expect_done(io, c, SPDK_BDEV_IO_STATUS_SUCCESS);
	CU_ASSERT(g_hubrx.lvs.current_io_t == 0);

	MOCK_CLEAR_P(spdk_bs_get_md_thread);
	ut_hubrx_teardown(io);
	free(sig);
}

int
main(int argc, char **argv)
{
	CU_pSuite	suite = NULL;
	unsigned int	num_failures;

	CU_initialize_registry();

	suite = CU_add_suite("lvol", NULL, NULL);

	CU_ADD_TEST(suite, ut_lvol_resv_store);
	CU_ADD_TEST(suite, ut_lvol_resv_generation_order);
	CU_ADD_TEST(suite, ut_lvol_hub_resv_leader);
	CU_ADD_TEST(suite, ut_lvol_resv_sync_from_leader);
	CU_ADD_TEST(suite, ut_lvol_resv_fetch_keeps_register_count);
	CU_ADD_TEST(suite, ut_lvol_hub_resv_as_nvmf_submits);
	CU_ADD_TEST(suite, ut_lvol_hub_resv_plain_io_ignores_stale_iovs);
	CU_ADD_TEST(suite, ut_lvol_resv_hub_detached_before_unload);
	CU_ADD_TEST(suite, ut_lvol_resv_sync_skips_detached_lvs);
	CU_ADD_TEST(suite, ut_lvol_destroy_secondary_busy_while_updating);
	CU_ADD_TEST(suite, ut_lvol_destroy_secondary_phantom_clone);
	CU_ADD_TEST(suite, ut_lvol_resv_follower_keeps_fetched_state);
	CU_ADD_TEST(suite, ut_lvol_resv_store_failure_restores_xattr);
	CU_ADD_TEST(suite, ut_lvol_resv_sync_backoff);
	CU_ADD_TEST(suite, ut_lvol_resv_hub_released_on_disconnect);
	CU_ADD_TEST(suite, ut_lvol_resv_hub_released_on_leadership);
	CU_ADD_TEST(suite, ut_lvol_resv_hub_released_on_lvs_remove);
	CU_ADD_TEST(suite, ut_lvol_resv_hub_released_on_close);
	CU_ADD_TEST(suite, ut_lvol_resv_hub_command_outlives_lvs);
	CU_ADD_TEST(suite, ut_lvol_resv_epoch_incarnation);
	CU_ADD_TEST(suite, ut_lvol_resv_forward);
	CU_ADD_TEST(suite, ut_lvs_init);
	CU_ADD_TEST(suite, ut_lvol_init);
	CU_ADD_TEST(suite, ut_lvol_snapshot);
	CU_ADD_TEST(suite, ut_lvol_group_snapshot_ordering);
	CU_ADD_TEST(suite, ut_lvol_group_snapshot_midfail_unfreezes_then_gcs);
	CU_ADD_TEST(suite, ut_lvol_group_snapshot_freeze_fail_unwinds);
	CU_ADD_TEST(suite, ut_lvol_group_snapshot_rejects_empty_and_null);
	CU_ADD_TEST(suite, ut_lvol_group_snapshot_unfreeze_nomem_retries);
	CU_ADD_TEST(suite, ut_lvol_group_snapshot_member_gone_before_freeze);
	CU_ADD_TEST(suite, ut_lvol_group_snapshot_member_gone_while_frozen);
	CU_ADD_TEST(suite, ut_lvol_group_snapshot_stuck_member_times_out);
	CU_ADD_TEST(suite, ut_lvol_clone);
	CU_ADD_TEST(suite, ut_lvs_destroy);
	CU_ADD_TEST(suite, ut_lvs_unload);
	CU_ADD_TEST(suite, ut_lvol_resize);
	CU_ADD_TEST(suite, ut_lvol_set_read_only);
	CU_ADD_TEST(suite, ut_lvol_hotremove);
	CU_ADD_TEST(suite, ut_vbdev_lvol_get_io_channel);
	CU_ADD_TEST(suite, ut_vbdev_lvol_io_type_supported);
	CU_ADD_TEST(suite, ut_lvol_read_write);
	CU_ADD_TEST(suite, ut_vbdev_lvol_submit_request);
	CU_ADD_TEST(suite, ut_lvol_nospace_is_a_write_error_not_a_failover);
	CU_ADD_TEST(suite, ut_lvol_redirected_nospace_completes_without_failover);
	CU_ADD_TEST(suite, ut_lvol_examine_config);
	CU_ADD_TEST(suite, ut_lvol_examine_disk);
	CU_ADD_TEST(suite, ut_lvol_rename);
	CU_ADD_TEST(suite, ut_bdev_finish);
	CU_ADD_TEST(suite, ut_lvs_rename);
	CU_ADD_TEST(suite, ut_lvol_seek);
	CU_ADD_TEST(suite, ut_esnap_dev_create);
	CU_ADD_TEST(suite, ut_lvol_esnap_clone_bad_args);
	CU_ADD_TEST(suite, ut_lvol_shallow_copy);
	CU_ADD_TEST(suite, ut_lvol_set_external_parent);
	CU_ADD_TEST(suite, ut_lvol_sync_start_success);
	CU_ADD_TEST(suite, ut_lvol_sync_start_refusals);
	CU_ADD_TEST(suite, ut_lvol_sync_stop_idle);
	CU_ADD_TEST(suite, ut_lvol_sync_remove_event);
	CU_ADD_TEST(suite, ut_lvol_sync_dump_info_json);
	CU_ADD_TEST(suite, ut_lvol_sync_stop_slot_drain);
	CU_ADD_TEST(suite, ut_lvol_sync_write_success);
	CU_ADD_TEST(suite, ut_lvol_sync_write_failures);
	CU_ADD_TEST(suite, ut_lvol_sync_stop_under_io);
	CU_ADD_TEST(suite, ut_lvol_sync_last_write_fails_after_stop);
	CU_ADD_TEST(suite, ut_lvol_sync_hublvol_offsets);
	CU_ADD_TEST(suite, ut_lvol_hub_data_only_write);
	CU_ADD_TEST(suite, ut_lvol_hub_data_only_xfer_cmd);
	CU_ADD_TEST(suite, ut_lvol_hub_data_only_migration);

	allocate_threads(5);
	set_thread(0);

	num_failures = spdk_ut_run_tests(argc, argv, NULL);
	CU_cleanup_registry();

	free_threads();

	return num_failures;
}
