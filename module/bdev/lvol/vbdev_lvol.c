/*   SPDX-License-Identifier: BSD-3-Clause
 *   Copyright (C) 2017 Intel Corporation.
 *   All rights reserved.
 *   Copyright (c) 2022-2023 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 */

#include "spdk/rpc.h"
#include "spdk/bdev_module.h"
#include "spdk/log.h"
#include "spdk/string.h"
#include "spdk/uuid.h"
#include "spdk/blob.h"
#include "spdk/endian.h"
#include "spdk/util.h"
#include "spdk_internal/thread.h"
#include "vbdev_lvol.h"

#include <sys/random.h>

static void vbdev_lvol_resv_refresh(struct spdk_lvol *lvol);
static void vbdev_lvol_hub_resv_request(struct spdk_lvol *hub, struct spdk_bdev_io *bdev_io);
static void vbdev_lvol_resv_hub_detach(struct lvol_store_bdev *lvs_bdev);
static bool vbdev_lvol_resv_lvs_known(struct lvol_store_bdev *lvs_bdev);


#define ID_SHIFT_AMOUNT       48                   // Number of bits to shift for ID extraction
#define OFFSET_MASK_48_BITS   ((1ULL << ID_SHIFT_AMOUNT) - 1)  // Mask for the lower 48 bits
#define OFFSET_SHIFT_AMOUNT   16                   // Number of bits to shift for original offset removal
#define OFFSET_MASK_16_BITS   ((1ULL << OFFSET_SHIFT_AMOUNT) - 1)  // Mask for the lower 16 bits
// Macro to extract the 16 highest bits (ID) from the offset
#define EXTRACT_ID(offset)     ((offset >> ID_SHIFT_AMOUNT) & OFFSET_MASK_16_BITS)
// Macro to adjust the offset, keeping only the 48 lowest bits
#define ADJUST_OFFSET(offset)  (offset & OFFSET_MASK_48_BITS)
#define COMBINE_OFFSET(offset, lvol_map_id, bdev_offset)  \
    (offset) = ((uint64_t)(lvol_map_id) << 48) | (bdev_offset)
	

struct lvol_sync_slot;

static void vbdev_lvol_sync_dump_info_json(struct spdk_lvol *lvol, struct spdk_json_write_ctx *w);

struct vbdev_lvol_io {
	struct spdk_blob_ext_io_opts ext_io_opts;
	bool redirect_in_progress;
	/* Synchronous replication: set by lvol_sync_submit for every mirrored IO
	 * (the context is not zeroed between IOs), read by its two completions. */
	struct lvol_sync_pair *sync_pair;
	struct lvol_sync_slot *sync_slot;
	uint8_t sync_pending;		/* legs not completed yet */
	bool sync_remote_failed;
	int sync_local_rc;
};

static TAILQ_HEAD(, lvol_store_bdev) g_spdk_lvol_pairs = TAILQ_HEAD_INITIALIZER(
			g_spdk_lvol_pairs);



static int vbdev_lvs_init(void);
static void vbdev_lvs_fini_start(void);
static int vbdev_lvs_get_ctx_size(void);
static int vbdev_lvs_config_json(struct spdk_json_write_ctx *w);
static void vbdev_lvs_examine_config(struct spdk_bdev *bdev);
static void vbdev_lvs_examine_disk(struct spdk_bdev *bdev);
static bool g_shutdown_started = false;

static struct spdk_bdev_module g_lvol_if = {
	.name = "lvol",
	.module_init = vbdev_lvs_init,
	.fini_start = vbdev_lvs_fini_start,
	.async_fini_start = true,
	.examine_config = vbdev_lvs_examine_config,
	.examine_disk = vbdev_lvs_examine_disk,
	.get_ctx_size = vbdev_lvs_get_ctx_size,
	.config_json = vbdev_lvs_config_json,
};

SPDK_BDEV_MODULE_REGISTER(lvol, &g_lvol_if)

static void _vbdev_lvol_destroy(struct spdk_lvol *lvol, spdk_lvol_op_complete cb_fn, void *cb_arg, bool is_sync);

// Check if a specific lvol is already in the queue
bool 
lvol_delete_requests_contains(struct spdk_lvol *t_lvol) {
	// Flag to track if lvol is found
	bool found = false;
	struct spdk_lvol_store *lvs = t_lvol->lvol_store;
	struct spdk_lvol *lvol = NULL;

    // Traverse the queue
	TAILQ_FOREACH(lvol, &lvs->pending_delete_requests, entry_to_delete) {
		if (lvol == t_lvol) {
			found = true;
			break;
		}
	}
	return found;
}
/* Asyn delete lvol queue implementation End */

struct lvol_store_bdev *
vbdev_get_lvs_bdev_by_lvs(struct spdk_lvol_store *lvs_orig)
{
	struct spdk_lvol_store *lvs = NULL;
	struct lvol_store_bdev *lvs_bdev = vbdev_lvol_store_first();

	while (lvs_bdev != NULL) {
		lvs = lvs_bdev->lvs;
		if (lvs == lvs_orig) {
			if (lvs_bdev->removal_in_progress) {
				/* We do not allow access to lvs that are being unloaded or
				 * destroyed */
				SPDK_DEBUGLOG(vbdev_lvol, "lvs %s: removal in progress\n",
					      lvs_orig->name);
				return NULL;
			} else {
				return lvs_bdev;
			}
		}
		lvs_bdev = vbdev_lvol_store_next(lvs_bdev);
	}

	return NULL;
}

static int
_vbdev_lvol_change_bdev_alias(struct spdk_lvol *lvol, const char *new_lvol_name)
{
	struct spdk_bdev_alias *tmp;
	char *old_alias;
	char *alias;
	int rc;
	int alias_number = 0;

	/* bdev representing lvols have only one alias,
	 * while we changed lvs name earlier, we have to iterate alias list to get one,
	 * and check if there is only one alias */

	TAILQ_FOREACH(tmp, spdk_bdev_get_aliases(lvol->bdev), tailq) {
		if (++alias_number > 1) {
			SPDK_ERRLOG("There is more than 1 alias in bdev %s\n", lvol->bdev->name);
			return -EINVAL;
		}

		old_alias = tmp->alias.name;
	}

	if (alias_number == 0) {
		SPDK_ERRLOG("There are no aliases in bdev %s\n", lvol->bdev->name);
		return -EINVAL;
	}

	alias = spdk_sprintf_alloc("%s/%s", lvol->lvol_store->name, new_lvol_name);
	if (alias == NULL) {
		SPDK_ERRLOG("Cannot alloc memory for alias\n");
		return -ENOMEM;
	}

	rc = spdk_bdev_alias_add(lvol->bdev, alias);
	if (rc != 0) {
		SPDK_ERRLOG("cannot add alias '%s'\n", alias);
		free(alias);
		return rc;
	}
	free(alias);

	rc = spdk_bdev_alias_del(lvol->bdev, old_alias);
	if (rc != 0) {
		SPDK_ERRLOG("cannot remove alias '%s'\n", old_alias);
		return rc;
	}

	return 0;
}

static struct lvol_store_bdev *
vbdev_get_lvs_bdev_by_bdev(struct spdk_bdev *bdev_orig)
{
	struct lvol_store_bdev *lvs_bdev = vbdev_lvol_store_first();

	while (lvs_bdev != NULL) {
		if (lvs_bdev->bdev == bdev_orig) {
			if (lvs_bdev->removal_in_progress) {
				/* We do not allow access to lvs that are being unloaded or
				 * destroyed */
				SPDK_DEBUGLOG(vbdev_lvol, "lvs %s: removal in progress\n",
					      lvs_bdev->lvs->name);
				return NULL;
			} else {
				return lvs_bdev;
			}
		}
		lvs_bdev = vbdev_lvol_store_next(lvs_bdev);
	}

	return NULL;
}

static void
vbdev_lvs_hotremove_cb(struct spdk_bdev *bdev)
{
	struct lvol_store_bdev *lvs_bdev;

	lvs_bdev = vbdev_get_lvs_bdev_by_bdev(bdev);
	if (lvs_bdev != NULL) {
		SPDK_NOTICELOG("bdev %s being removed: closing lvstore %s\n",
			       spdk_bdev_get_name(bdev), lvs_bdev->lvs->name);
		vbdev_lvs_unload(lvs_bdev->lvs, NULL, NULL);
	}
}

static void
vbdev_lvs_base_bdev_event_cb(enum spdk_bdev_event_type type, struct spdk_bdev *bdev,
			     void *event_ctx)
{
	switch (type) {
	case SPDK_BDEV_EVENT_REMOVE:
		vbdev_lvs_hotremove_cb(bdev);
		break;
	default:
		SPDK_NOTICELOG("Unsupported bdev event: type %d\n", type);
		break;
	}
}

static void
_vbdev_lvs_create_cb(void *cb_arg, struct spdk_lvol_store *lvs, int lvserrno)
{
	struct spdk_lvs_with_handle_req *req = cb_arg;
	struct lvol_store_bdev *lvs_bdev;
	struct spdk_bdev *bdev = req->base_bdev;
	struct spdk_bs_dev *bs_dev = req->bs_dev;

	if (lvserrno != 0) {
		assert(lvs == NULL);
		SPDK_ERRLOG("Cannot create lvol store bdev\n");
		goto end;
	}

	lvserrno = spdk_bs_bdev_claim(bs_dev, &g_lvol_if);
	if (lvserrno != 0) {
		SPDK_INFOLOG(vbdev_lvol, "Lvol store base bdev already claimed by another bdev\n");
		req->bs_dev->destroy(req->bs_dev);
		goto end;
	}

	assert(lvs != NULL);

	lvs_bdev = calloc(1, sizeof(*lvs_bdev));
	if (!lvs_bdev) {
		lvserrno = -ENOMEM;
		goto end;
	}
	lvs_bdev->lvs = lvs;
	lvs_bdev->bdev = bdev;
	lvs_bdev->req = NULL;

	TAILQ_INSERT_TAIL(&g_spdk_lvol_pairs, lvs_bdev, lvol_stores);
	SPDK_INFOLOG(vbdev_lvol, "Lvol store bdev inserted\n");

end:
	req->cb_fn(req->cb_arg, lvs, lvserrno);
	free(req);

	return;
}

int
vbdev_lvs_create(const char *base_bdev_name, const char *name, uint32_t cluster_sz,
		 enum lvs_clear_method clear_method, uint32_t num_md_pages_per_cluster_ratio,
		 spdk_lvs_op_with_handle_complete cb_fn, void *cb_arg)
{
	return vbdev_lvs_create_ext(base_bdev_name, name, cluster_sz, clear_method,
				    num_md_pages_per_cluster_ratio, false, cb_fn, cb_arg);
}

int
vbdev_lvs_create_ext(const char *base_bdev_name, const char *name, uint32_t cluster_sz,
		     enum lvs_clear_method clear_method, uint32_t num_md_pages_per_cluster_ratio,
		     bool md_journal, spdk_lvs_op_with_handle_complete cb_fn, void *cb_arg)
{
	struct spdk_bs_dev *bs_dev;
	struct spdk_lvs_with_handle_req *lvs_req;
	struct spdk_lvs_opts opts;
	int rc;
	int len;

	if (base_bdev_name == NULL) {
		SPDK_ERRLOG("missing base_bdev_name param\n");
		return -EINVAL;
	}

	spdk_lvs_opts_init(&opts);
	if (cluster_sz != 0) {
		opts.cluster_sz = cluster_sz;
	}

	if (clear_method != 0) {
		opts.clear_method = clear_method;
	}

	if (num_md_pages_per_cluster_ratio != 0) {
		opts.num_md_pages_per_cluster_ratio = num_md_pages_per_cluster_ratio;
	}

	opts.md_journal = md_journal;

	if (name == NULL) {
		SPDK_ERRLOG("missing name param\n");
		return -EINVAL;
	}

	len = strnlen(name, SPDK_LVS_NAME_MAX);

	if (len == 0 || len == SPDK_LVS_NAME_MAX) {
		SPDK_ERRLOG("name must be between 1 and %d characters\n", SPDK_LVS_NAME_MAX - 1);
		return -EINVAL;
	}
	snprintf(opts.name, sizeof(opts.name), "%s", name);
	opts.esnap_bs_dev_create = vbdev_lvol_esnap_dev_create;

	lvs_req = calloc(1, sizeof(*lvs_req));
	if (!lvs_req) {
		SPDK_ERRLOG("Cannot alloc memory for vbdev lvol store request pointer\n");
		return -ENOMEM;
	}

	rc = spdk_bdev_create_bs_dev_ext(base_bdev_name, vbdev_lvs_base_bdev_event_cb,
					 NULL, &bs_dev);
	if (rc < 0) {
		SPDK_ERRLOG("Cannot create blobstore device\n");
		free(lvs_req);
		return rc;
	}

	lvs_req->bs_dev = bs_dev;
	lvs_req->base_bdev = bs_dev->get_base_bdev(bs_dev);
	lvs_req->cb_fn = cb_fn;
	lvs_req->cb_arg = cb_arg;

	rc = spdk_lvs_init(bs_dev, &opts, _vbdev_lvs_create_cb, lvs_req);
	if (rc < 0) {
		free(lvs_req);
		bs_dev->destroy(bs_dev);
		return rc;
	}

	return 0;
}

static void
_vbdev_lvs_rename_cb(void *cb_arg, int lvserrno)
{
	struct spdk_lvs_req *req = cb_arg;
	struct spdk_lvol *tmp;

	if (lvserrno != 0) {
		SPDK_INFOLOG(vbdev_lvol, "Lvol store rename failed\n");
	} else {
		TAILQ_FOREACH(tmp, &req->lvol_store->lvols, link) {
			/* We have to pass current lvol name, since only lvs name changed */
			_vbdev_lvol_change_bdev_alias(tmp, tmp->name);
		}
	}

	req->cb_fn(req->cb_arg, lvserrno);
	free(req);
}

void
vbdev_lvs_rename(struct spdk_lvol_store *lvs, const char *new_lvs_name,
		 spdk_lvs_op_complete cb_fn, void *cb_arg)
{
	struct lvol_store_bdev *lvs_bdev;

	struct spdk_lvs_req *req;

	lvs_bdev = vbdev_get_lvs_bdev_by_lvs(lvs);
	if (!lvs_bdev) {
		SPDK_ERRLOG("No such lvol store found\n");
		cb_fn(cb_arg, -ENODEV);
		return;
	}

	req = calloc(1, sizeof(*req));
	if (!req) {
		SPDK_ERRLOG("Cannot alloc memory for vbdev lvol store request pointer\n");
		cb_fn(cb_arg, -ENOMEM);
		return;
	}
	req->cb_fn = cb_fn;
	req->cb_arg = cb_arg;
	req->lvol_store = lvs;

	spdk_lvs_rename(lvs, new_lvs_name, _vbdev_lvs_rename_cb, req);
}

static void
_vbdev_lvs_remove_cb(void *cb_arg, int lvserrno)
{
	struct lvol_store_bdev *lvs_bdev = cb_arg;
	struct spdk_lvs_req *req = lvs_bdev->req;

	if (lvserrno != 0) {
		SPDK_INFOLOG(vbdev_lvol, "Lvol store removed with error: %d.\n", lvserrno);
	}

	TAILQ_REMOVE(&g_spdk_lvol_pairs, lvs_bdev, lvol_stores);
	vbdev_lvol_resv_hub_detach(lvs_bdev);
	free(lvs_bdev);

	if (req->cb_fn != NULL) {
		req->cb_fn(req->cb_arg, lvserrno);
	}
	free(req);
}

static void
_vbdev_lvs_remove_lvol_cb(void *cb_arg, int lvolerrno)
{
	struct lvol_store_bdev *lvs_bdev = cb_arg;
	struct spdk_lvol_store *lvs = lvs_bdev->lvs;
	struct spdk_lvol *lvol;

	if (lvolerrno != 0) {
		SPDK_DEBUGLOG(vbdev_lvol, "Lvol removed with errno %d\n", lvolerrno);
	}

	if (TAILQ_EMPTY(&lvs->lvols)) {
		vbdev_lvol_resv_hub_detach(lvs_bdev);
		spdk_lvs_destroy(lvs, _vbdev_lvs_remove_cb, lvs_bdev);
		return;
	}

	lvol = TAILQ_FIRST(&lvs->lvols);
	while (lvol != NULL) {
		if (spdk_lvol_deletable(lvol)) {
			// _vbdev_lvol_destroy(lvol, _vbdev_lvs_remove_lvol_cb, lvs_bdev, true);
			vbdev_lvol_destroy(lvol, _vbdev_lvs_remove_lvol_cb, lvs_bdev, true);
			return;
		}
		lvol = TAILQ_NEXT(lvol, link);
	}

	/* If no lvol is deletable, that means there is circular dependency. */
	SPDK_ERRLOG("Lvols left in lvs, but unable to delete.\n");
	assert(false);
}

static bool
_vbdev_lvs_are_lvols_closed(struct spdk_lvol_store *lvs)
{
	struct spdk_lvol *lvol;

	TAILQ_FOREACH(lvol, &lvs->lvols, link) {
		if (lvol->ref_count != 0) {
			return false;
		}
	}
	return true;
}

static void
_vbdev_lvs_remove_bdev_unregistered_cb(void *cb_arg, int bdeverrno)
{
	struct lvol_store_bdev *lvs_bdev = cb_arg;
	struct spdk_lvol_store *lvs = lvs_bdev->lvs;

	if (bdeverrno != 0) {
		SPDK_DEBUGLOG(vbdev_lvol, "Lvol unregistered with errno %d\n", bdeverrno);
	}

	/* Lvol store can be unloaded once all lvols are closed. */
	if (_vbdev_lvs_are_lvols_closed(lvs)) {
		vbdev_lvol_resv_hub_detach(lvs_bdev);
		spdk_lvs_unload(lvs, _vbdev_lvs_remove_cb, lvs_bdev);
	}
}

static void
_vbdev_lvs_remove(struct spdk_lvol_store *lvs, spdk_lvs_op_complete cb_fn, void *cb_arg,
		  bool destroy)
{
	struct spdk_lvs_req *req;
	struct lvol_store_bdev *lvs_bdev;
	struct spdk_lvol *lvol, *tmp;

	lvs_bdev = vbdev_get_lvs_bdev_by_lvs(lvs);
	if (!lvs_bdev) {
		SPDK_ERRLOG("No such lvol store found\n");
		if (cb_fn != NULL) {
			cb_fn(cb_arg, -ENODEV);
		}
		return;
	}

	req = calloc(1, sizeof(*req));
	if (!req) {
		SPDK_ERRLOG("Cannot alloc memory for vbdev lvol store request pointer\n");
		if (cb_fn != NULL) {
			cb_fn(cb_arg, -ENOMEM);
		}
		return;
	}

	lvs_bdev->removal_in_progress = true;

	req->cb_fn = cb_fn;
	req->cb_arg = cb_arg;
	lvs_bdev->req = req;

	if (_vbdev_lvs_are_lvols_closed(lvs)) {
		/* The reservation hub lets go of the lvolstore before it is unloaded or destroyed:
		 * both free it before they complete, and a hub command completing in between would
		 * otherwise follow lvs_bdev into freed memory. Detaching again later is a no-op. */
		vbdev_lvol_resv_hub_detach(lvs_bdev);
		if (destroy) {
			spdk_lvs_destroy(lvs, _vbdev_lvs_remove_cb, lvs_bdev);
			return;
		}
		spdk_lvs_unload(lvs, _vbdev_lvs_remove_cb, lvs_bdev);
		return;
	}
	if (destroy) {
		_vbdev_lvs_remove_lvol_cb(lvs_bdev, 0);
		return;
	}
	TAILQ_FOREACH_SAFE(lvol, &lvs->lvols, link, tmp) {
		if (lvol->bdev == NULL) {
			spdk_lvol_close(lvol, _vbdev_lvs_remove_bdev_unregistered_cb, lvs_bdev);
			continue;
		}
		spdk_bdev_unregister(lvol->bdev, _vbdev_lvs_remove_bdev_unregistered_cb, lvs_bdev);
	}
}

static int
vbdev_lvs_destroy_tdevs_poller(void *ctx) {
	struct spdk_lvs_req *req = ctx;
	struct spdk_lvol_store *lvs = req->lvol_store;	

	if (!TAILQ_EMPTY(&lvs->transfer_devs)) {
		return SPDK_POLLER_BUSY;
	}

	if (spdk_unload_lvs_poll_group(lvs)) {
		return SPDK_POLLER_BUSY;
	}

	_vbdev_lvs_remove(lvs, req->cb_fn, req->cb_arg, req->destroy);
	spdk_poller_unregister(&req->poller);
	req->poller = NULL;
	free(req);
	return -1;

}

void
vbdev_lvs_unload(struct spdk_lvol_store *lvs, spdk_lvs_op_complete cb_fn, void *cb_arg)
{
	struct spdk_lvs_req *req;
	struct spdk_transfer_dev *tdev;

	req = calloc(1, sizeof(*req));
	if (!req) {
		SPDK_ERRLOG("Cannot alloc memory for vbdev lvol store request pointer\n");
		if (cb_fn != NULL) {
			cb_fn(cb_arg, -ENOMEM);
		}
		return;
	}
	req->cb_fn = cb_fn;
	req->cb_arg = cb_arg;
	req->lvol_store = lvs;
	req->destroy = false;

	TAILQ_FOREACH(tdev, &lvs->transfer_devs, entry) {
		if (tdev->dev_in_remove) {
			continue;
		}
		spdk_lvs_rmt_bdev_remove(tdev);
	}

	req->poller = spdk_poller_register(vbdev_lvs_destroy_tdevs_poller, req, 100000); // 100ms
}

void
vbdev_lvs_destruct(struct spdk_lvol_store *lvs, spdk_lvs_op_complete cb_fn, void *cb_arg)
{
	// _vbdev_lvs_remove(lvs, cb_fn, cb_arg, true);
	struct spdk_lvs_req *req;
	struct spdk_transfer_dev *tdev;

	req = calloc(1, sizeof(*req));
	if (!req) {
		SPDK_ERRLOG("Cannot alloc memory for vbdev lvol store request pointer\n");
		if (cb_fn != NULL) {
			cb_fn(cb_arg, -ENOMEM);
		}
		return;
	}
	req->cb_fn = cb_fn;
	req->cb_arg = cb_arg;
	req->lvol_store = lvs;
	req->destroy = true;

	TAILQ_FOREACH(tdev, &lvs->transfer_devs, entry) {
		if (tdev->dev_in_remove) {
			continue;
		}
		spdk_lvs_rmt_bdev_remove(tdev);
	}

	req->poller = spdk_poller_register(vbdev_lvs_destroy_tdevs_poller, req, 100000); // 100ms
}

struct lvol_store_bdev *
vbdev_lvol_store_first(void)
{
	struct lvol_store_bdev *lvs_bdev;

	lvs_bdev = TAILQ_FIRST(&g_spdk_lvol_pairs);
	if (lvs_bdev) {
		SPDK_INFOLOG(vbdev_lvol, "Starting lvolstore iteration at %p\n", lvs_bdev->lvs);
	}

	return lvs_bdev;
}

struct lvol_store_bdev *
vbdev_lvol_store_next(struct lvol_store_bdev *prev)
{
	struct lvol_store_bdev *lvs_bdev;

	if (prev == NULL) {
		SPDK_ERRLOG("prev argument cannot be NULL\n");
		return NULL;
	}

	lvs_bdev = TAILQ_NEXT(prev, lvol_stores);
	if (lvs_bdev) {
		SPDK_INFOLOG(vbdev_lvol, "Continuing lvolstore iteration at %p\n", lvs_bdev->lvs);
	}

	return lvs_bdev;
}

static struct spdk_lvol_store *
_vbdev_get_lvol_store_by_uuid(const struct spdk_uuid *uuid)
{
	struct spdk_lvol_store *lvs = NULL;
	struct lvol_store_bdev *lvs_bdev = vbdev_lvol_store_first();

	while (lvs_bdev != NULL) {
		lvs = lvs_bdev->lvs;
		if (spdk_uuid_compare(&lvs->uuid, uuid) == 0) {
			return lvs;
		}
		lvs_bdev = vbdev_lvol_store_next(lvs_bdev);
	}
	return NULL;
}

struct spdk_lvol_store *
vbdev_get_lvol_store_by_uuid(const char *uuid_str)
{
	struct spdk_uuid uuid;

	if (spdk_uuid_parse(&uuid, uuid_str)) {
		return NULL;
	}

	return _vbdev_get_lvol_store_by_uuid(&uuid);
}

struct spdk_lvol_store *
vbdev_get_lvol_store_by_name(const char *name)
{
	struct spdk_lvol_store *lvs = NULL;
	struct lvol_store_bdev *lvs_bdev = vbdev_lvol_store_first();

	while (lvs_bdev != NULL) {
		lvs = lvs_bdev->lvs;
		if (strncmp(lvs->name, name, sizeof(lvs->name)) == 0) {
			return lvs;
		}
		lvs_bdev = vbdev_lvol_store_next(lvs_bdev);
	}
	return NULL;
}

struct vbdev_lvol_destroy_ctx {
	struct spdk_lvol *lvol;
	bool is_sync;
	spdk_lvol_op_complete cb_fn;
	void *cb_arg;
};

static void
_vbdev_lvol_unregister_unload_lvs(void *cb_arg, int lvserrno)
{
	struct lvol_bdev *lvol_bdev = cb_arg;
	struct lvol_store_bdev *lvs_bdev = lvol_bdev->lvs_bdev;

	if (lvserrno != 0) {
		SPDK_INFOLOG(vbdev_lvol, "Lvol store removed with error: %d.\n", lvserrno);
	}

	TAILQ_REMOVE(&g_spdk_lvol_pairs, lvs_bdev, lvol_stores);
	free(lvs_bdev);

	spdk_bdev_destruct_done(&lvol_bdev->bdev, lvserrno);
	free(lvol_bdev);
}

static void
_vbdev_lvol_unregister_cb(void *ctx, int lvolerrno)
{
	struct lvol_bdev *lvol_bdev = ctx;
	struct lvol_store_bdev *lvs_bdev = lvol_bdev->lvs_bdev;

	if (g_shutdown_started && _vbdev_lvs_are_lvols_closed(lvs_bdev->lvs)) {
		vbdev_lvol_resv_hub_detach(lvs_bdev);
		spdk_lvs_unload(lvs_bdev->lvs, _vbdev_lvol_unregister_unload_lvs, lvol_bdev);
		return;
	}

	spdk_bdev_destruct_done(&lvol_bdev->bdev, lvolerrno);
	free(lvol_bdev);
}

static int
vbdev_lvol_unregister(void *ctx)
{
	struct spdk_lvol *lvol = ctx;
	struct lvol_bdev *lvol_bdev;

	assert(lvol != NULL);
	lvol_bdev = SPDK_CONTAINEROF(lvol->bdev, struct lvol_bdev, bdev);

	spdk_bdev_alias_del_all(lvol->bdev);
	spdk_lvol_close(lvol, _vbdev_lvol_unregister_cb, lvol_bdev);

	/* return 1 to indicate we have an operation that must finish asynchronously before the
	 *  lvol is closed
	 */
	return 1;
}

static void
bdev_lvol_async_delete_cb(void *cb_arg, int lvolerrno);

static void
_vbdev_lvol_destroy_cb(void *cb_arg, int bdeverrno)
{
	struct vbdev_lvol_destroy_ctx *ctx = cb_arg;
	struct spdk_lvol *lvol = ctx->lvol;

	if (bdeverrno < 0) {
		SPDK_INFOLOG(vbdev_lvol, "Could not unregister bdev during lvol (%s) destroy\n",
			     lvol->unique_id);
		ctx->cb_fn(ctx->cb_arg, bdeverrno);
		free(ctx);
		return;
	}

	spdk_lvol_destroy(lvol, ctx->cb_fn, ctx->cb_arg);
	free(ctx);
}

static void
bdev_lvol_async_delete_cpl_cb(void *cb_arg, int lvolerrno) {
	struct spdk_lvol_store *lvs = cb_arg;
	struct spdk_lvol *lvol, *tmp;
	struct vbdev_lvol_destroy_ctx *ctx;

	if (lvolerrno != 0) {
		SPDK_ERRLOG("Error async deleting lvol in lvs %s, error %d.\n", lvs->name, lvolerrno);
		if (!lvs->leader || lvolerrno == ERR_LEADERSHIP_CHANGED) {
			// If there is an error, we need to set the deletion status to failed.
			// This will be used to check if the async delete request has failed.
			SPDK_ERRLOG("drain async deleting lvol queue in lvs %s, error ERR_LEADERSHIP_CHANGED.\n", lvs->name);
			TAILQ_FOREACH_SAFE(lvol, &lvs->pending_delete_requests, entry_to_delete, tmp) {
				TAILQ_REMOVE(&lvs->pending_delete_requests, lvol, entry_to_delete);
				lvol->deletion_failed = true;
				lvol->failed_rc = ERR_LEADERSHIP_CHANGED;
			}
			lvs->is_deletion_in_progress = false;
			return;
		}
	}

	if (!TAILQ_EMPTY(&lvs->pending_delete_requests)) {
		lvol = TAILQ_FIRST(&lvs->pending_delete_requests);
		if (!lvol) {
			SPDK_ERRLOG("NULL lvol found in pending delete requests.\n");
			bdev_lvol_async_delete_cpl_cb(lvs, -ENODEV);
			return;
		}

		ctx = calloc(1, sizeof(*ctx));
		if (!ctx) {
			SPDK_ERRLOG("Cannot allocate ctx for delete lvol.\n");
			lvol->deletion_failed = true;
			lvol->failed_rc = -ENOMEM;
			bdev_lvol_async_delete_cpl_cb(lvs, -ENOMEM);
			return;
		}

		ctx->lvol = lvol;
		ctx->is_sync = false;

		lvs->is_deletion_in_progress = true;
		lvol->deletion_status = 1;
		spdk_lvol_destroy_async(lvol, bdev_lvol_async_delete_cb, ctx);
		return;
	}

	lvs->is_deletion_in_progress = false;
	return;
}

static void
bdev_lvol_async_delete_cb(void *cb_arg, int lvolerrno)
{
	struct vbdev_lvol_destroy_ctx *ctx = cb_arg;
	struct spdk_lvol *lvol = ctx->lvol;
	struct spdk_lvol_store *lvs = lvol->lvol_store;

	if (lvolerrno != 0) {
		// Set the previous error. This will be used to check is the async delete lvol request has failed.
		SPDK_ERRLOG("Error async deleting lvol %s in clearing the clusters, error %d. \n", lvol->unique_id, lvolerrno);
		lvol->deletion_failed = true;
		if (!lvs->leader) {
			lvol->failed_rc = ERR_LEADERSHIP_CHANGED;
		} else {
			lvol->failed_rc = lvolerrno;
		}
		TAILQ_REMOVE(&lvs->pending_delete_requests, lvol, entry_to_delete);
		bdev_lvol_async_delete_cpl_cb(lvs, lvolerrno);
		free(ctx);
		return;
	}

	SPDK_NOTICELOG("lvol uuid %s name %s async delete completed. \n", lvol->unique_id, lvol->name);

	// Remove the lvol from the pending delete requests queue.
	lvol->deletion_status = 2;
	TAILQ_REMOVE(&lvs->pending_delete_requests, lvol, entry_to_delete);
	bdev_lvol_async_delete_cpl_cb(lvs, lvolerrno);
	free(ctx);
	return;
}

static void
_vbdev_lvol_destroy(struct spdk_lvol *lvol, spdk_lvol_op_complete cb_fn, void *cb_arg, bool is_sync)
{
	struct vbdev_lvol_destroy_ctx *ctx;
	size_t count;

	assert(lvol != NULL);
	assert(cb_fn != NULL);

	/* Callers other than _vbdev_lvs_remove() must ensure the lvstore is not being removed. */
	assert(cb_fn == _vbdev_lvs_remove_lvol_cb ||
	       vbdev_get_lvs_bdev_by_lvs(lvol->lvol_store) != NULL);

	/* Check if it is possible to delete lvol */
	spdk_blob_get_clones(lvol->lvol_store->blobstore, lvol->blob_id, NULL, &count);
	if (count > 1) {
		/* throw an error */
		SPDK_ERRLOG("Cannot delete lvol\n");
		cb_fn(cb_arg, -EPERM);
		return;
	}

	ctx = calloc(1, sizeof(*ctx));
	if (!ctx) {
		SPDK_ERRLOG("Cannot allocate MEM for delete ctx lvol.\n");
		cb_fn(cb_arg, -ENOMEM);
		return;
	}

	ctx->lvol = lvol;
	ctx->is_sync = is_sync;
	ctx->cb_fn = cb_fn;
	ctx->cb_arg = cb_arg;

	// If it is sync delete request or lvol is hublvol, we can directly unregister the bdev.
	if (is_sync || (strcmp("hublvol", lvol->name) == 0)) {	
		uint16_t map_id = spdk_blob_get_map_id(lvol->blob);
		if (map_id < 65535) {
			lvol->lvol_store->lvol_map.lvol[map_id] = NULL;
		}

		if (spdk_lvol_is_degraded(lvol)) {
			spdk_lvol_close(lvol, _vbdev_lvol_destroy_cb, ctx);
			return;
		}

		spdk_bdev_unregister(lvol->bdev, _vbdev_lvol_destroy_cb, ctx);
		return;
	}

	spdk_lvol_destroy_async(lvol, bdev_lvol_async_delete_cb, ctx);
	cb_fn(cb_arg, 0);
}

void
vbdev_lvol_destroy(struct spdk_lvol *lvol, spdk_lvol_op_complete cb_fn, void *cb_arg, bool is_sync)
{
	// struct lvol_store_bdev *lvs_bdev;
	struct spdk_lvol_store *lvs = lvol->lvol_store;
	size_t count;

	if (lvol->action_in_progress == true) {
		SPDK_ERRLOG("lvol %s: cannot destroy: has other action in progress.\n", lvol->unique_id);
		cb_fn(cb_arg, -EBUSY);
		return;
	}

	/* Check if it is possible to delete lvol. On a non-leader every clone is an
	 * open lvol: an entry without an open blob is a leftover of a blob this node
	 * never exposed, and counting it refused the delete for good (bf34, see
	 * spdk_bs_drop_unopened_clone_entries). */
	if (!lvs->leader) {
		spdk_bs_drop_unopened_clone_entries(lvs->blobstore, lvol->blob_id);
	}
	spdk_blob_get_clones(lvs->blobstore, lvol->blob_id, NULL, &count);
	if (count > 1) {
		/* throw an error */
		SPDK_ERRLOG("lvol %s: cannot destroy: has %lu clones\n", lvol->unique_id, count);
		cb_fn(cb_arg, -EPERM);
		return;
	}

	/*
	 * During destruction of an lvolstore, _vbdev_lvs_unload() iterates through lvols until they
	 * are all deleted. There may be some IO required
	 */

	// lvs_bdev = vbdev_get_lvs_bdev_by_lvs(lvs);
	// if (lvs_bdev == NULL) {
	// 	SPDK_ERRLOG("lvol %s: lvolstore is being removed\n",
	// 		      lvol->unique_id);
	// 	cb_fn(cb_arg, -ENODEV);
	// 	return;
	// }

	if (!lvs->leader) {
		// check blob state it must be CLEAN
		// copy the blob
		SPDK_NOTICELOG("Deleting blob 0x%" PRIx64 " in secondary mode.\n", lvol->blob_id);

		if (lvol->hublvol) {
			_vbdev_lvol_destroy(lvol, cb_fn, cb_arg, true);
			return;
		}

		/* A failover update of this blob is still running (started by
		 * the delete of the snapshot below it): copying or freeing it
		 * now would let the update write into freed memory. Answer
		 * -EBUSY; the control plane retries. */
		if (spdk_blob_locked_operation_in_progress(lvol->blob)) {
			SPDK_ERRLOG("Deleting blob 0x%" PRIx64 " in secondary mode: its metadata update "
				    "is still running, retry (-EBUSY)\n", lvol->blob_id);
			cb_fn(cb_arg, -EBUSY);
			return;
		}

		if (spdk_lvol_copy_blob(lvol)) {
			SPDK_ERRLOG("Deleting blob 0x%" PRIx64 " in secondary mode failed not enough resources.\n", lvol->blob_id);
			cb_fn(cb_arg, -ENOMEM);
			return;
		}
		//we should check the chain of snapshot -> snapshot
		//and update the clone if the clone is snapshot
		_vbdev_lvol_destroy(lvol, cb_fn, cb_arg, true);
		return;
	}

	//Check if any other deletion request is in progress
	if (is_sync == true) {
		if(lvs->is_deletion_in_progress == true && (lvol->deletion_status == 0)) {
			// Operation not permitted as there is already async delete request in progress.
			SPDK_ERRLOG("Cannot operate sync delete request as Async delete lvol is already in progress.\n");
			cb_fn(cb_arg, -EBUSY);
			return;
		}

		if ((lvol->deletion_status == 1) || lvol->deletion_failed || lvol_delete_requests_contains(lvol)) {
			// Operation not permitted as there is already sync delete request in progress.
			SPDK_ERRLOG("Cannot operate sync delete request as async delete lvol is failed or not completed.\n");
			cb_fn(cb_arg, -EPERM);
			return;
		}
		_vbdev_lvol_destroy(lvol, cb_fn, cb_arg, is_sync);
		return;
	}
	
	if (lvs->is_deletion_in_progress == true) {
		// Check is delete request for this lvol is already in queue.
		if (lvol_delete_requests_contains(lvol)) {
			// Queue this request and return.
			SPDK_NOTICELOG("Delete lvol request for the lvol %s is already in queue.\n", lvol->unique_id);
			cb_fn(cb_arg, 0);
			return;	
		}
		lvol->deletion_status = 0;
		lvol->deletion_failed = false;
		SPDK_NOTICELOG("async Lvol %s delete requests is queued, other lvol delete in progress.\n", lvol->unique_id);
		// ret = lvol_delete_requests_enqueue(lvol);
		TAILQ_INSERT_TAIL(&lvs->pending_delete_requests, lvol, entry_to_delete);
		cb_fn(cb_arg, 0);
		return;
	}
	lvs->is_deletion_in_progress = true;
	lvol->deletion_status = 1;
	lvol->deletion_failed = false;
	TAILQ_INSERT_TAIL(&lvs->pending_delete_requests, lvol, entry_to_delete);
	_vbdev_lvol_destroy(lvol, cb_fn, cb_arg, is_sync);
}

static char *
vbdev_lvol_find_name(struct spdk_lvol *lvol, spdk_blob_id blob_id)
{
	struct spdk_lvol_store *lvs;
	struct spdk_lvol *_lvol;

	assert(lvol != NULL);

	lvs = lvol->lvol_store;

	assert(lvs);

	TAILQ_FOREACH(_lvol, &lvs->lvols, link) {
		if (_lvol->blob_id == blob_id) {
			return _lvol->name;
		}
	}

	return NULL;
}

static int
vbdev_lvol_dump_info_json(void *ctx, struct spdk_json_write_ctx *w)
{
	struct spdk_lvol *lvol = ctx;
	struct lvol_store_bdev *lvs_bdev;
	struct spdk_bdev *bdev;
	struct spdk_blob *blob;
	spdk_blob_id *ids = NULL;
	size_t count, i;
	char *name;
	int rc = 0;

	spdk_json_write_named_object_begin(w, "lvol");

	lvs_bdev = vbdev_get_lvs_bdev_by_lvs(lvol->lvol_store);
	if (!lvs_bdev) {
		SPDK_ERRLOG("No such lvol store found\n");
		rc = -ENODEV;
		goto end;
	}

	bdev = lvs_bdev->bdev;

	spdk_json_write_named_uuid(w, "lvol_store_uuid", &lvol->lvol_store->uuid);

	spdk_json_write_named_string(w, "base_bdev", spdk_bdev_get_name(bdev));

	blob = lvol->blob;

	spdk_json_write_named_bool(w, "thin_provision", spdk_blob_is_thin_provisioned(blob));

	spdk_json_write_named_uint64(w, "num_allocated_clusters",
				     spdk_blob_get_num_allocated_clusters(blob));

	spdk_json_write_named_bool(w, "snapshot", spdk_blob_is_snapshot(blob));

	spdk_json_write_named_bool(w, "clone", spdk_blob_is_clone(blob));
	spdk_json_write_named_bool(w, "lvol_leadership", lvol->leader);
	spdk_json_write_named_bool(w, "lvs_leadership", lvol->lvol_store->leader);
	spdk_json_write_named_uint64(w, "blobid", spdk_blob_get_id(blob));
	spdk_json_write_named_uint64(w, "map_id", lvol->map_id);
	spdk_json_write_named_uint8(w, "geometry", spdk_blob_get_geometry(blob));
	spdk_json_write_named_uint32(w, "open_ref", spdk_blob_get_open_ref(blob));
	spdk_json_write_named_uint8(w, "lvol_priority_class", lvol->priority_class);

	if (spdk_blob_is_clone(blob)) {
		spdk_blob_id snapshotid = spdk_blob_get_parent_snapshot(lvol->lvol_store->blobstore, lvol->blob_id);
		if (snapshotid != SPDK_BLOBID_INVALID) {
			name = vbdev_lvol_find_name(lvol, snapshotid);
			if (name != NULL) {
				spdk_json_write_named_string(w, "base_snapshot", name);
			} else {
				SPDK_ERRLOG("Cannot obtain snapshots name\n");
			}
		}
	}

	if (spdk_blob_is_snapshot(blob)) {
		/* Take a number of clones */
		rc = spdk_blob_get_clones(lvol->lvol_store->blobstore, lvol->blob_id, NULL, &count);
		if (rc == -ENOMEM && count > 0) {
			ids = malloc(sizeof(spdk_blob_id) * count);
			if (ids == NULL) {
				SPDK_ERRLOG("Cannot allocate memory for clone IDs %" PRIu64 " of snapshot %" PRIx64 " \n", count, lvol->blob_id);
				rc = -ENOMEM;
				goto end;
			}

			rc = spdk_blob_get_clones(lvol->lvol_store->blobstore, lvol->blob_id, ids, &count);
			if (rc == 0) {
				spdk_json_write_named_array_begin(w, "clones");
				for (i = 0; i < count; i++) {
					name = vbdev_lvol_find_name(lvol, ids[i]);
					if (name != NULL) {
						spdk_json_write_string(w, name);
					} else {
						SPDK_ERRLOG("Cannot obtain clone name for snapshot %" PRIx64 " clone %" PRIx64 "\n", lvol->blob_id, ids[i]);
					}

				}
				spdk_json_write_array_end(w);
			}
			free(ids);
		}

	}

	spdk_json_write_named_bool(w, "esnap_clone", spdk_blob_is_esnap_clone(blob));

	if (spdk_blob_is_esnap_clone(blob)) {
		const char *name;
		size_t name_len;

		rc = spdk_blob_get_esnap_id(blob, (const void **)&name, &name_len);
		if (rc == 0 && name != NULL && strnlen(name, name_len) + 1 == name_len) {
			spdk_json_write_named_string(w, "external_snapshot_name", name);
		}
	}

	vbdev_lvol_sync_dump_info_json(lvol, w);

end:
	spdk_json_write_object_end(w);

	return rc;
}

static void
vbdev_lvol_write_config_json(struct spdk_bdev *bdev, struct spdk_json_write_ctx *w)
{
	/* Nothing to dump as lvol configuration is saved on physical device. */
}

static struct spdk_io_channel *
vbdev_lvol_get_io_channel(void *ctx)
{
	struct spdk_lvol *lvol = ctx;

	return spdk_lvol_get_io_channel(lvol);
}

static bool
vbdev_lvol_io_type_supported(void *ctx, enum spdk_bdev_io_type io_type)
{
	struct spdk_lvol *lvol = ctx;

	switch (io_type) {
	case SPDK_BDEV_IO_TYPE_WRITE:
	case SPDK_BDEV_IO_TYPE_UNMAP:
	case SPDK_BDEV_IO_TYPE_WRITE_ZEROES:
		return !spdk_blob_is_read_only(lvol->blob);
	case SPDK_BDEV_IO_TYPE_RESET:
	case SPDK_BDEV_IO_TYPE_READ:
	case SPDK_BDEV_IO_TYPE_SEEK_DATA:
	case SPDK_BDEV_IO_TYPE_SEEK_HOLE:
		return true;
	case SPDK_BDEV_IO_TYPE_NVME_IO:
		/* The hublvol carries the reservation commands of the other nodes */
		return lvol->hublvol;
	default:
		return false;
	}
}

static bool 
check_IO_type(enum spdk_bdev_io_type type) {
	if (type == SPDK_BDEV_IO_TYPE_READ  || 
		type == SPDK_BDEV_IO_TYPE_WRITE || 
		type == SPDK_BDEV_IO_TYPE_UNMAP || 
		type == SPDK_BDEV_IO_TYPE_WRITE_ZEROES) {
		return true;
	}
	return false;
}

static void
vbdev_lvol_submit_request(struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io);

static void
lvol_op_comp(void *cb_arg, int bserrno)
{
	struct spdk_bdev_io *bdev_io = cb_arg;
	enum spdk_bdev_io_status status = SPDK_BDEV_IO_STATUS_SUCCESS;
	// struct spdk_io_channel *ch = spdk_bdev_io_get_io_channel(bdev_io);
	// spdk_sub_stat_ext(ch);
	struct spdk_lvol *lvol = bdev_io->bdev->ctxt;
	struct spdk_lvol_store *lvs = lvol->lvol_store;
	__atomic_sub_fetch(&lvs->current_io_t, 1, __ATOMIC_SEQ_CST);

	if (bserrno == -ENOTCONN && lvs->ha_fenced) {
		/* Two-node arbitration: IO held while the LVS awaited a verdict and then
		 * fenced. Return ANA inaccessible so the host retries on the peer's path
		 * (sbcli docs/design/two-node-arbitration.md, invariant 7). */
		spdk_bdev_io_complete_nvme_status(bdev_io, 0, SPDK_NVME_SCT_PATH,
						  SPDK_NVME_SC_ASYMMETRIC_ACCESS_INACCESSIBLE);
		return;
	}

	if (bserrno == -ENOSPC) {
		/* The devices under the lvstore are out of space. That is a write error for
		 * the host, never a sign of a lost leader: no freeze, no port block, no
		 * leadership change (bed bf26 2026-11-17: on a full cluster every leader
		 * failed this way in turn, blocked its ports, and the hosts lost their
		 * paths after ctrl-loss-tmo). */
		uint64_t offset = bdev_io->u.bdev.offset_blocks;
		struct spdk_lvol *target = lvol;

		if (lvol->hublvol) {
			target = lvs->lvol_map.lvol[offset >> 48];
		}
		SPDK_NOTICELOG("FAILED IO blob: %" PRIu64 " LBA: %" PRIu64 " CNT %" PRIu64
			       " type %d: out of space\n", target ? target->blob_id : 0,
			       bdev_io->u.bdev.offset_blocks, bdev_io->u.bdev.num_blocks, bdev_io->type);
		spdk_bdev_io_complete_nvme_status(bdev_io, 0, SPDK_NVME_SCT_GENERIC,
						  SPDK_NVME_SC_CAPACITY_EXCEEDED);
		return;
	}

	if (bserrno != 0) {

		uint64_t offset = bdev_io->u.bdev.offset_blocks;
		if (lvol->hublvol) {
			lvol = lvs->lvol_map.lvol[offset >> 48];
		}

		if (!lvs->queue_failed_rsp && lvs->timeout_trigger != 1) {
			spdk_lvs_queued_failed_IO(lvs);
		}

		if (lvs->queue_failed_rsp) {
			if (spdk_lvs_queued_rsp(lvs, bdev_io)) {
				return;
			}
		}
		SPDK_NOTICELOG("FAILED IO blob: %" PRIu64 " LBA: %" PRIu64 " CNT %" PRIu64 " type %d, rc %d \n",
		 	lvol->blob_id, bdev_io->u.bdev.offset_blocks, bdev_io->u.bdev.num_blocks, bdev_io->type, bserrno);
		if (bserrno == -ENOMEM) {
			status = SPDK_BDEV_IO_STATUS_NOMEM;
		} else {
			status = SPDK_BDEV_IO_STATUS_FAILED;
		}
	}

	spdk_bdev_io_complete(bdev_io, status);
}

static void lvol_sync_submit(struct spdk_lvol *lvol, struct lvol_sync_pair *pair,
			     struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io);

static void
lvol_unmap(struct spdk_lvol *lvol, struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io)
{
	uint64_t start_page, num_pages;
	struct spdk_blob *blob = lvol->blob;
	struct lvol_sync_pair *pair = __atomic_load_n(&lvol->sync_pair, __ATOMIC_ACQUIRE);

	if (spdk_unlikely(pair != NULL)) {
		lvol_sync_submit(lvol, pair, ch, bdev_io);
		return;
	}

	start_page = bdev_io->u.bdev.offset_blocks;
	num_pages = bdev_io->u.bdev.num_blocks;

	spdk_blob_io_unmap(blob, ch, start_page, num_pages, lvol_op_comp, bdev_io);
}

static void
hublvol_unmap(struct spdk_lvol *lvol, struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io)
{
	uint64_t start_page, num_pages;
	struct spdk_blob *blob = lvol->blob;

	start_page = ADJUST_OFFSET(bdev_io->u.bdev.offset_blocks);
	num_pages = bdev_io->u.bdev.num_blocks;

	spdk_blob_io_unmap(blob, ch, start_page, num_pages, lvol_op_comp, bdev_io);
}

static void
lvol_seek_data(struct spdk_lvol *lvol, struct spdk_bdev_io *bdev_io)
{
	bdev_io->u.bdev.seek.offset = spdk_blob_get_next_allocated_io_unit(lvol->blob,
				      bdev_io->u.bdev.offset_blocks);

	struct spdk_lvol_store *lvs = lvol->lvol_store;
	__atomic_sub_fetch(&lvs->current_io_t, 1, __ATOMIC_SEQ_CST);
	spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_SUCCESS);
}

static void
lvol_seek_hole(struct spdk_lvol *lvol, struct spdk_bdev_io *bdev_io)
{
	bdev_io->u.bdev.seek.offset = spdk_blob_get_next_unallocated_io_unit(lvol->blob,
				      bdev_io->u.bdev.offset_blocks);
	struct spdk_lvol_store *lvs = lvol->lvol_store;					  
	__atomic_sub_fetch(&lvs->current_io_t, 1, __ATOMIC_SEQ_CST);

	spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_SUCCESS);
}

static void
lvol_write_zeroes(struct spdk_lvol *lvol, struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io)
{
	uint64_t start_page, num_pages;
	struct spdk_blob *blob = lvol->blob;
	struct lvol_sync_pair *pair = __atomic_load_n(&lvol->sync_pair, __ATOMIC_ACQUIRE);

	if (spdk_unlikely(pair != NULL)) {
		lvol_sync_submit(lvol, pair, ch, bdev_io);
		return;
	}

	start_page = bdev_io->u.bdev.offset_blocks;
	num_pages = bdev_io->u.bdev.num_blocks;

	spdk_blob_io_write_zeroes(blob, ch, start_page, num_pages, lvol_op_comp, bdev_io);
}

static void
hublvol_write_zeroes(struct spdk_lvol *lvol, struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io)
{
	uint64_t start_page, num_pages;
	struct spdk_blob *blob = lvol->blob;
	
	start_page = ADJUST_OFFSET(bdev_io->u.bdev.offset_blocks);
	num_pages = bdev_io->u.bdev.num_blocks;

	spdk_blob_io_write_zeroes(blob, ch, start_page, num_pages, lvol_op_comp, bdev_io);
}

static void
lvol_read(struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io)
{
	uint64_t start_page, num_pages;
	struct spdk_lvol *lvol = bdev_io->bdev->ctxt;
	struct spdk_blob *blob = lvol->blob;
	struct vbdev_lvol_io *lvol_io = (struct vbdev_lvol_io *)bdev_io->driver_ctx;

	start_page = bdev_io->u.bdev.offset_blocks;
	num_pages = bdev_io->u.bdev.num_blocks;

	lvol_io->ext_io_opts.size = sizeof(lvol_io->ext_io_opts);
	lvol_io->ext_io_opts.memory_domain = bdev_io->u.bdev.memory_domain;
	lvol_io->ext_io_opts.memory_domain_ctx = bdev_io->u.bdev.memory_domain_ctx;

	spdk_blob_io_readv_ext(blob, ch, bdev_io->u.bdev.iovs, bdev_io->u.bdev.iovcnt, start_page,
			       num_pages, lvol_op_comp, bdev_io, &lvol_io->ext_io_opts);
}


static void
hublvol_read(struct spdk_lvol *lvol, struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io)
{
	uint64_t start_page, num_pages;	
	struct spdk_blob *blob = lvol->blob;
	struct vbdev_lvol_io *lvol_io = (struct vbdev_lvol_io *)bdev_io->driver_ctx;

	start_page = ADJUST_OFFSET(bdev_io->u.bdev.offset_blocks);
	num_pages = bdev_io->u.bdev.num_blocks;

	lvol_io->ext_io_opts.size = sizeof(lvol_io->ext_io_opts);
	lvol_io->ext_io_opts.memory_domain = bdev_io->u.bdev.memory_domain;
	lvol_io->ext_io_opts.memory_domain_ctx = bdev_io->u.bdev.memory_domain_ctx;

	spdk_blob_io_readv_ext(blob, ch, bdev_io->u.bdev.iovs, bdev_io->u.bdev.iovcnt, start_page,
			       num_pages, lvol_op_comp, bdev_io, &lvol_io->ext_io_opts);
}

struct vbdev_lvol_migration_ctx {
	struct spdk_lvol *lvol;
	struct spdk_lvol *snapshot;
	struct spdk_thread *thread;
	struct spdk_bdev_io *bdev_io;
	int rc;
};

static void
handle_snapshot_post_migration_cpl(void *cbarg) {
	struct vbdev_lvol_migration_ctx *ctx = cbarg;
	// Done processing special signal
	SPDK_NOTICELOG("Snapshot post migration 7.\n");
	if (ctx->rc != 0) {
		SPDK_NOTICELOG("Snapshot post migration 8.\n");
		SPDK_ERRLOG("Snapshot post migration handling failed with rc %d.\n", ctx->rc);
		lvol_op_comp(ctx->bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
		free(ctx);
		return;
	}
	SPDK_NOTICELOG("Snapshot post migration 9.\n");
	// lvol_op_comp(ctx->bdev_io, SPDK_BDEV_IO_STATUS_SUCCESS);
	lvol_op_comp(ctx->bdev_io, 0);
	free(ctx);
}

static void
handle_snapshot_post_migration_add_clone_cpl(void *cb_arg, int lvolerrno)
{
	struct vbdev_lvol_migration_ctx *ctx = cb_arg;
	SPDK_NOTICELOG("Snapshot post migration 5.\n");
	if (lvolerrno != 0) {
		SPDK_ERRLOG("Failed to add lvol %s as clone to the snapshot after migration.\n", ctx->lvol->name);
		ctx->rc = lvolerrno;
	}
	SPDK_NOTICELOG("Snapshot post migration 6.\n");
	ctx->lvol->migration_flag = false;
	spdk_thread_send_msg(ctx->thread, handle_snapshot_post_migration_cpl, ctx);
}

static void
handle_snapshot_post_migration(void *cbarg)
{
	struct vbdev_lvol_migration_ctx *ctx = cbarg;
	struct spdk_lvol *lvol = ctx->lvol;
	struct spdk_lvol *snapshot = ctx->snapshot;
	SPDK_NOTICELOG("Snapshot post migration 2.\n");
	if (snapshot != NULL) {
		SPDK_NOTICELOG("Snapshot post migration 3.\n");
		spdk_lvol_chain(snapshot, lvol, handle_snapshot_post_migration_add_clone_cpl, ctx);
		return;
	}
	SPDK_NOTICELOG("Snapshot post migration 4.\n");
	lvol->migration_flag = false;
	spdk_thread_send_msg(ctx->thread, handle_snapshot_post_migration_cpl, ctx);
}

static bool
process_migration_write_request(struct spdk_bdev_io *bdev_io, struct spdk_lvol *lvol)
{
    struct iovec *iov;
	struct spdk_lvol *snapshot = NULL;
	struct spdk_bdev *bdev = NULL;
	struct vbdev_lvol_migration_ctx *ctx = NULL;
	bool find_signal = false;
    int i;
    char buf[512];  // small temporary buffer for signal parsing

    // Iterate through all iovs in the write I/O
    for (i = 0; i < bdev_io->u.bdev.iovcnt; i++) {
        iov = &bdev_io->u.bdev.iovs[i];

        // Copy a small part for inspection (don't need the full data)
        size_t copy_len = iov->iov_len < sizeof(buf) - 1 ? iov->iov_len : sizeof(buf) - 1;
        memcpy(buf, iov->iov_base, copy_len);
        buf[copy_len] = '\0';

        // Check if this I/O carries the migration signal
        if (strncmp(buf, "transfer_task_completed:", 24) == 0) {
			find_signal = true;
            const char *snapshot_name = buf + 24;

            SPDK_NOTICELOG("Transfer task completed signal received. Snapshot: %s\n", snapshot_name);
			ctx = calloc(1, sizeof(*ctx));
			if (ctx == NULL) {
				SPDK_ERRLOG("Failed to allocate memory for migration context\n");
				lvol_op_comp(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
				return true;
			}
			ctx->lvol = lvol;
			ctx->bdev_io = bdev_io;
			ctx->thread = spdk_get_thread();
            // Handle according to snapshot name
            if (strcmp(snapshot_name, "none") != 0) {
				bdev = spdk_bdev_get_by_name(snapshot_name);
				if (bdev == NULL) {
					SPDK_ERRLOG("bdev '%s' does not exist\n", snapshot_name);
					free(ctx);
					lvol_op_comp(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
					return true;
				}

				snapshot = vbdev_lvol_get_from_bdev(bdev);
				if (snapshot == NULL) {
					SPDK_ERRLOG("snapshot '%s' does not exist\n", snapshot_name);
					free(ctx);
					lvol_op_comp(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
					return true;
				}
            }
			ctx->snapshot = snapshot;
			break;
		}
	}

	if (find_signal) {
		SPDK_NOTICELOG("Snapshot post migration 1.\n");
		// Add lvol as clone to the snapshot
		// using thread for hublvol bcs the hub lvol opend in md thread
		struct spdk_thread *thread = spdk_bs_get_md_thread(lvol->lvol_store->blobstore);
		spdk_thread_send_msg(thread, handle_snapshot_post_migration, ctx);
		return true;
	}
	return false;
}

static void
lvol_write(struct spdk_lvol *lvol, struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io)
{
	uint64_t start_page, num_pages;
	struct spdk_blob *blob = lvol->blob;
	struct vbdev_lvol_io *lvol_io = (struct vbdev_lvol_io *)bdev_io->driver_ctx;
	struct lvol_sync_pair *pair = __atomic_load_n(&lvol->sync_pair, __ATOMIC_ACQUIRE);

	if (spdk_unlikely(pair != NULL)) {
		lvol_sync_submit(lvol, pair, ch, bdev_io);
		return;
	}
	
	start_page = bdev_io->u.bdev.offset_blocks;
	num_pages = bdev_io->u.bdev.num_blocks;

	lvol_io->ext_io_opts.size = sizeof(lvol_io->ext_io_opts);
	lvol_io->ext_io_opts.memory_domain = bdev_io->u.bdev.memory_domain;
	lvol_io->ext_io_opts.memory_domain_ctx = bdev_io->u.bdev.memory_domain_ctx;

	spdk_blob_io_writev_ext(blob, ch, bdev_io->u.bdev.iovs, bdev_io->u.bdev.iovcnt, start_page,
				num_pages, lvol_op_comp, bdev_io, &lvol_io->ext_io_opts);
}

/*
 * Transfer commands (migration and replication), see spdk_lvol_xfer_cmd_hdr:
 * a write of SPDK_LVOL_XFER_CMD_SIZE bytes at offset 0 through the transfer
 * hub that holds a valid command is executed instead of written.
 */
struct vbdev_lvol_xfer_cmd_ctx {
	struct spdk_lvol	*lvol;
	struct spdk_bdev_io	*bdev_io;
	struct spdk_thread	*thread;
	/* Points into the write buffer, which stays valid until bdev_io is
	 * completed; or into copy when the command spans several iovs. */
	const uint32_t		*entries;
	uint32_t		count;
	int			rc;
	uint8_t			*copy;
	/* -EBUSY (an extent page of the blob is being written): retried */
	struct spdk_poller	*busy_poller;
	uint64_t		busy_deadline;	/* ticks */
	uint64_t		busy_delay_us;
	uint32_t		busy_retries;
};

/* spdk_blob_alloc_clusters answers -EBUSY while the blob is frozen or one of
 * its extent pages is being written: nothing was done, try again. A landing
 * volume's extent page is written by the transfer's own previous allocation
 * and by the merge, both of which finish in milliseconds; the command waits
 * for them instead of failing the transfer on the source. */
#define VBDEV_LVOL_XFER_BUSY_FIRST_US	1000
#define VBDEV_LVOL_XFER_BUSY_MAX_US	50000
#define VBDEV_LVOL_XFER_BUSY_BUDGET_S	5

/*
 * Complete a failed command. Not through lvol_op_comp: a failed command is not
 * a path failure and must not start the failed-IO / demotion handling.
 */
static void
vbdev_lvol_xfer_cmd_fail(struct spdk_bdev_io *bdev_io, enum spdk_bdev_io_status status)
{
	struct spdk_lvol *hub = bdev_io->bdev->ctxt;

	__atomic_sub_fetch(&hub->lvol_store->current_io_t, 1, __ATOMIC_SEQ_CST);
	spdk_bdev_io_complete(bdev_io, status);
}

static void
vbdev_lvol_xfer_cmd_complete(void *arg)
{
	struct vbdev_lvol_xfer_cmd_ctx *ctx = arg;
	struct spdk_bdev_io *bdev_io = ctx->bdev_io;

	if (ctx->rc == 0) {
		lvol_op_comp(bdev_io, 0);
	} else {
		SPDK_ERRLOG("lvol %s: transfer command (alloc %u clusters) failed: %d\n",
			    ctx->lvol->name, ctx->count, ctx->rc);
		vbdev_lvol_xfer_cmd_fail(bdev_io, ctx->rc == -ENOMEM ? SPDK_BDEV_IO_STATUS_NOMEM :
					 SPDK_BDEV_IO_STATUS_FAILED);
	}
	spdk_free(ctx->copy);
	free(ctx);
}

static void vbdev_lvol_xfer_alloc_on_md(void *arg);

static int
vbdev_lvol_xfer_alloc_retry(void *arg)
{
	struct vbdev_lvol_xfer_cmd_ctx *ctx = arg;

	spdk_poller_unregister(&ctx->busy_poller);
	vbdev_lvol_xfer_alloc_on_md(ctx);
	return SPDK_POLLER_BUSY;
}

static void
vbdev_lvol_xfer_alloc_cpl(void *cb_arg, int bserrno)
{
	struct vbdev_lvol_xfer_cmd_ctx *ctx = cb_arg;

	if (bserrno == -EBUSY) {
		/* on the md thread: retry there, later */
		if (ctx->busy_retries == 0) {
			ctx->busy_deadline = spdk_get_ticks() + VBDEV_LVOL_XFER_BUSY_BUDGET_S * spdk_get_ticks_hz();
			ctx->busy_delay_us = VBDEV_LVOL_XFER_BUSY_FIRST_US;
		}
		if (spdk_get_ticks() < ctx->busy_deadline) {
			ctx->busy_poller = SPDK_POLLER_REGISTER(vbdev_lvol_xfer_alloc_retry, ctx,
						ctx->busy_delay_us);
			if (ctx->busy_poller != NULL) {
				ctx->busy_retries++;
				ctx->busy_delay_us = spdk_min(ctx->busy_delay_us * 2, VBDEV_LVOL_XFER_BUSY_MAX_US);
				return;
			}
		}
		SPDK_ERRLOG("lvol %s: transfer command (alloc %u clusters) still busy after %u retries\n",
				    ctx->lvol->name, ctx->count, ctx->busy_retries);
	} else if (ctx->busy_retries != 0) {
		SPDK_NOTICELOG("lvol %s: transfer command (alloc %u clusters) waited out %u busy answer(s): %d\n",
				       ctx->lvol->name, ctx->count, ctx->busy_retries, bserrno);
	}
	ctx->rc = bserrno;
	spdk_thread_send_msg(ctx->thread, vbdev_lvol_xfer_cmd_complete, ctx);
}

static void
vbdev_lvol_xfer_alloc_on_md(void *arg)
{
	struct vbdev_lvol_xfer_cmd_ctx *ctx = arg;

	spdk_blob_alloc_clusters(ctx->lvol->blob, ctx->entries, ctx->count,
				 vbdev_lvol_xfer_alloc_cpl, ctx);
}

/*
 * Returns true when bdev_io carries a valid transfer command; the command is
 * then executed (or fails) and completes bdev_io. Returns false for any other
 * write, which the caller writes as data. Once the header is valid, the IO is
 * never written as data: that would put the command into the lvol at LBA 0.
 */
static bool
vbdev_lvol_try_xfer_cmd(struct spdk_lvol *lvol, struct spdk_bdev_io *bdev_io)
{
	struct vbdev_lvol_xfer_cmd_ctx *ctx;
	const struct spdk_lvol_xfer_cmd_hdr *cmd;
	struct iovec *iov = &bdev_io->u.bdev.iovs[0];
	size_t used;

	if (bdev_io->u.bdev.num_blocks * bdev_io->bdev->blocklen != SPDK_LVOL_XFER_CMD_SIZE ||
	    bdev_io->u.bdev.iovcnt < 1 || iov->iov_len < sizeof(*cmd)) {
		return false;
	}

	/* The header is in the first iov: check it there, nothing allocated yet. */
	cmd = iov->iov_base;
	if (cmd->magic != SPDK_LVOL_XFER_CMD_MAGIC ||
	    strncmp(cmd->name, SPDK_LVOL_XFER_CMD_NAME, sizeof(cmd->name)) != 0 ||
	    cmd->version != SPDK_LVOL_XFER_CMD_VERSION ||
	    cmd->type != SPDK_LVOL_XFER_CMD_ALLOC_CLUSTERS ||
	    cmd->count == 0 || cmd->count > SPDK_LVOL_XFER_CMD_MAX_ENTRIES) {
		return false;
	}

	/* It is a command: from here on it completes as one, never as data. */
	ctx = calloc(1, sizeof(*ctx));
	if (ctx == NULL) {
		SPDK_ERRLOG("lvol %s: transfer command: no memory for the context\n", lvol->name);
		vbdev_lvol_xfer_cmd_fail(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
		return true;
	}

	/* Header and the entries in use; the rest of the command is padding. */
	used = sizeof(*cmd) + cmd->count * sizeof(uint32_t);

	if (iov->iov_len >= used) {
		/* Usual case: the entries are in the first iov, used in place. */
		ctx->entries = cmd->entries;
	} else {
		/* Rare: the command spans several iovs. */
		ctx->copy = spdk_malloc(used, 0, NULL, SPDK_ENV_SOCKET_ID_ANY, SPDK_MALLOC_DMA);
		if (ctx->copy == NULL) {
			SPDK_ERRLOG("lvol %s: transfer command: no memory to copy %zu bytes\n",
				    lvol->name, used);
			free(ctx);
			vbdev_lvol_xfer_cmd_fail(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
			return true;
		}
		spdk_copy_iovs_to_buf(ctx->copy, used, bdev_io->u.bdev.iovs, bdev_io->u.bdev.iovcnt);
		ctx->entries = ((const struct spdk_lvol_xfer_cmd_hdr *)ctx->copy)->entries;
	}

	ctx->lvol = lvol;
	ctx->bdev_io = bdev_io;
	ctx->thread = spdk_get_thread();
	ctx->count = cmd->count;

	SPDK_DEBUGLOG(vbdev_lvol, "lvol %s: transfer command: alloc %u clusters\n",
		      lvol->name, ctx->count);

	spdk_thread_send_msg(spdk_bs_get_md_thread(lvol->lvol_store->blobstore),
			     vbdev_lvol_xfer_alloc_on_md, ctx);
	return true;
}

static void
hublvol_write(struct spdk_lvol *lvol, struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io)
{
	uint64_t start_page, num_pages;
	struct spdk_blob *blob = lvol->blob;
	struct vbdev_lvol_io *lvol_io = (struct vbdev_lvol_io *)bdev_io->driver_ctx;
	bool data_only;

	start_page = ADJUST_OFFSET(bdev_io->u.bdev.offset_blocks);	
	/* Sync replication mirrors host writes here, and a host payload can look
	 * like a transfer command or the migration-completed signal. The source
	 * writes it as data, so the data-only bit has it written as data here too. */
	data_only = (start_page & SPDK_LVOL_HUB_DATA_ONLY) != 0;
	start_page &= ~SPDK_LVOL_HUB_DATA_ONLY;
	num_pages = bdev_io->u.bdev.num_blocks;

	lvol_io->ext_io_opts.size = sizeof(lvol_io->ext_io_opts);
	lvol_io->ext_io_opts.memory_domain = bdev_io->u.bdev.memory_domain;
	lvol_io->ext_io_opts.memory_domain_ctx = bdev_io->u.bdev.memory_domain_ctx;

	/* Transfer command (migration and replication): offset 0,
	 * SPDK_LVOL_XFER_CMD_BLOCKS blocks. */
	if (!data_only && start_page == 0 && vbdev_lvol_try_xfer_cmd(lvol, bdev_io)) {
		return;
	}

	if (!data_only && lvol->migration_flag && start_page == 0 && num_pages == 1) {
		//check if the migrate is completed signal recieved
		// we should extract snapshot name and add this lvol as clone to it
		// mark migrate process completed
		// from this point we can expect real IO from clients
		
		SPDK_NOTICELOG("Migration completed for lvol %s blob id %" PRIu64 "\n",
			       lvol->name, lvol->blob_id);
		if (process_migration_write_request(bdev_io, lvol)) {
			return;
		}
	}

	spdk_blob_io_writev_ext(blob, ch, bdev_io->u.bdev.iovs, bdev_io->u.bdev.iovcnt, start_page,
				num_pages, lvol_op_comp, bdev_io, &lvol_io->ext_io_opts);
}

static int
lvol_reset(struct spdk_bdev_io *bdev_io)
{
	struct spdk_lvol *lvol = bdev_io->bdev->ctxt;
	SPDK_NOTICELOG("FAILED reset IO OP in blob: %" PRIu64 " blocks at LBA: %" PRIu64 " blocks CNT %" PRIu64 " and the type is %d \n",
		 lvol->blob_id, bdev_io->u.bdev.offset_blocks, bdev_io->u.bdev.num_blocks, bdev_io->type);
	struct spdk_lvol_store *lvs = lvol->lvol_store;
	__atomic_sub_fetch(&lvs->current_io_t, 1, __ATOMIC_SEQ_CST);
	spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);	
	return 0;
}

static void
lvol_get_buf_cb(struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io, bool success)
{
	if (!success) {
		struct spdk_lvol *lvol = bdev_io->bdev->ctxt;
		SPDK_NOTICELOG("FAILED getbuf IO OP in blob: %" PRIu64 " blocks at LBA: %" PRIu64 " blocks CNT %" PRIu64 " and the type is %d \n",
		 			lvol->blob_id, bdev_io->u.bdev.offset_blocks, bdev_io->u.bdev.num_blocks, bdev_io->type);
		struct spdk_lvol_store *lvs = lvol->lvol_store;
		__atomic_sub_fetch(&lvs->current_io_t, 1, __ATOMIC_SEQ_CST);
		spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
		return;
	}

	lvol_read(ch, bdev_io);
}

static void
hublvol_get_buf_cb(struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io, bool success)
{
	struct spdk_lvol *lvol = bdev_io->bdev->ctxt;
	struct spdk_lvol_store *lvs = lvol->lvol_store;

	uint64_t offset =  bdev_io->u.bdev.offset_blocks;
	uint16_t id = EXTRACT_ID(offset);
	struct spdk_lvol *org_lvol = lvs->lvol_map.lvol[id];

	if (!success) {
		offset = ADJUST_OFFSET(offset);
		SPDK_NOTICELOG("FAILED getbuf IO OP in blob: %" PRIu64 " blocks at LBA: %" PRIu64 " blocks CNT %" PRIu64 " and the type is %d \n",
		 			org_lvol->blob_id, offset, bdev_io->u.bdev.num_blocks, bdev_io->type);
		__atomic_sub_fetch(&lvs->current_io_t, 1, __ATOMIC_SEQ_CST);
		spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
		return;
	}

	hublvol_read(org_lvol, ch, bdev_io);
}

struct ctx_redirect_req {
	struct spdk_io_channel *ch;
	struct spdk_bdev_io *bdev_io;
};

static inline void
blob_ext_io_opts_to_bdev_opts(struct spdk_bdev_ext_io_opts *dst, struct spdk_blob_ext_io_opts *src)
{
	memset(dst, 0, sizeof(*dst));
	dst->size = sizeof(*dst);
	dst->memory_domain = src->memory_domain;
	dst->memory_domain_ctx = src->memory_domain_ctx;
}

/* True when a redirected IO came back from the leader with NVMe "Capacity
 * Exceeded" (lvol_op_comp on the leader, -ENOSPC from its devices). */
static bool
vbdev_lvol_io_is_nospace(struct spdk_bdev_io *bdev_io)
{
	uint32_t cdw0;
	int sct, sc;

	spdk_bdev_io_get_nvme_status(bdev_io, &cdw0, &sct, &sc);
	return sct == SPDK_NVME_SCT_GENERIC && sc == SPDK_NVME_SC_CAPACITY_EXCEEDED;
}

static void
_pt_complete_io(struct spdk_bdev_io *bdev_io, bool success, void *cb_arg)
{
	struct ctx_redirect_req *ctx = cb_arg;
	struct spdk_bdev_io *orig_io = ctx->bdev_io;
	struct spdk_lvol *lvol = orig_io->bdev->ctxt;
	struct spdk_lvol_store *lvs = lvol->lvol_store;
	struct vbdev_lvol_io *io_ctx = (struct vbdev_lvol_io *)orig_io->driver_ctx;
	int status = success ? SPDK_BDEV_IO_STATUS_SUCCESS : SPDK_BDEV_IO_STATUS_FAILED;

	/* Complete the original IO and then free the one that we created here*/
	__atomic_sub_fetch(&lvs->hub_dev.redirected_io_count, 1, __ATOMIC_SEQ_CST);
	if (!io_ctx->redirect_in_progress) {
		SPDK_ERRLOG("Double completion or use-after-complete for IO %p\n", orig_io);
		free(ctx);
		return;
	}

	io_ctx->redirect_in_progress = false;  // Clear flag

	if (status == SPDK_BDEV_IO_STATUS_SUCCESS) {
		spdk_bdev_io_complete(orig_io, status);
		spdk_bdev_free_io(bdev_io);
		free(ctx);
		return;
	}

	if (vbdev_lvol_io_is_nospace(bdev_io)) {
		/* The leader answered: its devices are out of space. A write error for the
		 * host, not a failed leader -- no failover, no resend. */
		spdk_bdev_free_io(bdev_io);
		free(ctx);
		spdk_bdev_io_complete_nvme_status(orig_io, 0, SPDK_NVME_SCT_GENERIC,
						  SPDK_NVME_SC_CAPACITY_EXCEEDED);
		return;
	}

	// Failure path: trigger failover and resend original IO
	if (!lvs->skip_redirecting) {
		SPDK_ERRLOG("FAILED IO on hub bdev. Starting failover.\n");
		spdk_change_redirect_state(lvs, false);
	}
	SPDK_ERRLOG("FAILED IO on hub bdev. redirected.\n");
	spdk_bdev_free_io(bdev_io);  // Still safe here
	vbdev_lvol_submit_request(ctx->ch, orig_io);
	free(ctx);
}

static void
redirect_get_buf_cb(struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io, bool success)
{
	struct spdk_lvol *lvol = bdev_io->bdev->ctxt;
	struct spdk_lvol_store *lvs = lvol->lvol_store;
	struct spdk_redirect_dev *hub_dev = &lvs->hub_dev;
	struct spdk_bdev_ext_io_opts bdev_io_opts;
	struct spdk_io_channel *hub_ch;
	struct ctx_redirect_req *ctx;
	
	uint64_t offset = 0;
	COMBINE_OFFSET(offset, lvol->map_id, bdev_io->u.bdev.offset_blocks);

	if (!success) {		
		SPDK_NOTICELOG("FAILED getbuf redirect blob: %" PRIu64 " blocks at LBA: %" PRIu64 " blocks CNT %" PRIu64 " and the type is %d \n",
		 			lvol->blob_id, bdev_io->u.bdev.offset_blocks, bdev_io->u.bdev.num_blocks, bdev_io->type);
		spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
		return;
	}

	if (hub_dev->state != HUBLVOL_CONNECTED) {
		SPDK_ERRLOG("ERROR on bdev_io submission! hubdev is not connected. start failover.\n");
		spdk_change_redirect_state(lvs, false);	
		vbdev_lvol_submit_request(ch, bdev_io);
		return;
	}

	ctx = calloc(1, sizeof(*ctx));
	if (!ctx) {	
		SPDK_NOTICELOG("FAILED IO - Cannot allocate ctx for redirect IO. \n");
		spdk_change_redirect_state(lvs, false);
		vbdev_lvol_submit_request(ch, bdev_io);
		return;
	}
	ctx->bdev_io = bdev_io;
	ctx->ch = ch;

	struct vbdev_lvol_io *lvol_io = (struct vbdev_lvol_io *)bdev_io->driver_ctx;
	lvol_io->ext_io_opts.size = sizeof(lvol_io->ext_io_opts);
	lvol_io->ext_io_opts.memory_domain = bdev_io->u.bdev.memory_domain;
	lvol_io->ext_io_opts.memory_domain_ctx = bdev_io->u.bdev.memory_domain_ctx;
	blob_ext_io_opts_to_bdev_opts(&bdev_io_opts, &lvol_io->ext_io_opts);
	hub_ch = spdk_bs_get_hub_channel(ch);
	__atomic_add_fetch(&lvs->hub_dev.redirected_io_count, 1, __ATOMIC_SEQ_CST);
	int rc = spdk_bdev_readv_blocks_ext(hub_dev->desc, hub_ch, bdev_io->u.bdev.iovs, bdev_io->u.bdev.iovcnt, offset,
			       bdev_io->u.bdev.num_blocks, _pt_complete_io, ctx, &bdev_io_opts);
	if (rc != 0) {
		__atomic_sub_fetch(&lvs->hub_dev.redirected_io_count, 1, __ATOMIC_SEQ_CST);
		SPDK_ERRLOG("ERROR on bdev_io submission!\n");
		spdk_change_redirect_state(lvs, false);
		vbdev_lvol_submit_request(ch, bdev_io);
		free(ctx);
	}
}

static void
vbdev_redirect_request_to_hublvol(struct spdk_lvol *lvol, struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io, bool is_hublvol_io) {
	struct spdk_lvol_store *lvs = lvol->lvol_store;
	struct vbdev_lvol_io *lvol_io = (struct vbdev_lvol_io *)bdev_io->driver_ctx;
	struct spdk_redirect_dev *hub_dev = &lvs->hub_dev;
	struct spdk_io_channel *hub_ch;
	struct ctx_redirect_req *ctx = NULL;
	struct spdk_bdev_ext_io_opts bdev_io_opts;
	int rc = 0;
	uint64_t offset = 0;

	if (is_hublvol_io) {
		offset = bdev_io->u.bdev.offset_blocks;
	} else {	
		COMBINE_OFFSET(offset, lvol->map_id, bdev_io->u.bdev.offset_blocks);
	}

	if (hub_dev->state == HUBLVOL_CONNECTED) {
		//TODO check the state for channel
		if (hub_dev->desc == NULL) {
			SPDK_ERRLOG("Hublvol desc is NULL. should not be.\n");
			spdk_change_redirect_state(lvs, true);
			vbdev_lvol_submit_request(ch, bdev_io);		
			return;
		}

		hub_ch = spdk_bs_get_hub_channel(ch);
		if (!hub_ch) {
			hub_ch = spdk_bdev_get_io_channel(hub_dev->desc);
			SPDK_NOTICELOG("1 Hublvol channel %p ref count %d.\n", hub_ch, spdk_io_channel_get_ref_count(hub_ch));
			if (!hub_ch || !spdk_bs_set_hub_channel(ch, hub_ch, hub_dev->desc)) {
				SPDK_NOTICELOG("Hublvol state is in connected mode but we lost the desc due to internal error."
							"we try to connect now but we will not wait and the failover will started.\n");
				spdk_change_redirect_state(lvs, true);
				vbdev_lvol_submit_request(ch, bdev_io);
				return;
			}
		}
		//TODO if we can not create ch from hub bdev
	} else {
		SPDK_NOTICELOG("Hublvol is not connected. we try to connect now but we will not wait and the failover will started.\n");
		spdk_change_redirect_state(lvs, false);		
		vbdev_lvol_submit_request(ch, bdev_io);
		return;
	}

	if (bdev_io->type != SPDK_BDEV_IO_TYPE_READ && !lvs->read_only) {
		ctx = calloc(1, sizeof(*ctx));
		if (!ctx) {
			SPDK_NOTICELOG("FAILED IO - Cannot allocate ctx for redirect IO. \n");
			spdk_change_redirect_state(lvs, false);
			vbdev_lvol_submit_request(ch, bdev_io);
			return;
		}
		__atomic_add_fetch(&lvs->hub_dev.redirected_io_count, 1, __ATOMIC_SEQ_CST);
		ctx->bdev_io = bdev_io;
		ctx->ch = ch;
	}

	lvol_io->redirect_in_progress = true;
	switch (bdev_io->type) {
	case SPDK_BDEV_IO_TYPE_READ:
		spdk_bdev_io_get_buf(bdev_io, redirect_get_buf_cb,
				     bdev_io->u.bdev.num_blocks * bdev_io->bdev->blocklen);
		break;
	case SPDK_BDEV_IO_TYPE_WRITE:
		if (lvs->read_only) {
			free(ctx);
			spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
			return;
		}

		lvol_io->ext_io_opts.size = sizeof(lvol_io->ext_io_opts);
		lvol_io->ext_io_opts.memory_domain = bdev_io->u.bdev.memory_domain;
		lvol_io->ext_io_opts.memory_domain_ctx = bdev_io->u.bdev.memory_domain_ctx;
		blob_ext_io_opts_to_bdev_opts(&bdev_io_opts, &lvol_io->ext_io_opts);
		rc = spdk_bdev_writev_blocks_ext(hub_dev->desc, hub_ch, bdev_io->u.bdev.iovs,
						 bdev_io->u.bdev.iovcnt, offset, bdev_io->u.bdev.num_blocks,
						  _pt_complete_io, ctx, &bdev_io_opts);
		break;
	case SPDK_BDEV_IO_TYPE_WRITE_ZEROES:
		if (lvs->read_only) {
			free(ctx);
			spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
			return;
		}
		rc = spdk_bdev_write_zeroes_blocks(hub_dev->desc, hub_ch, offset,
						   bdev_io->u.bdev.num_blocks,
						   _pt_complete_io, ctx);
		break;
	case SPDK_BDEV_IO_TYPE_UNMAP:
		rc = spdk_bdev_unmap_blocks(hub_dev->desc, hub_ch, offset,
					    bdev_io->u.bdev.num_blocks,
					    _pt_complete_io, ctx);
		break;
	default:
		SPDK_INFOLOG(vbdev_lvol, "lvol: unsupported I/O type %d\n", bdev_io->type);
		spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
		return;
	}

	if (rc != 0) {
		__atomic_sub_fetch(&lvs->hub_dev.redirected_io_count, 1, __ATOMIC_SEQ_CST);
		SPDK_ERRLOG("ERROR on bdev_io submission!\n");
		spdk_change_redirect_state(lvs, false);
		vbdev_lvol_submit_request(ch, bdev_io);
		if (ctx) {
			free(ctx);
		}
	}
	return;
}

static void
_pt_complete_io_after_migrate(struct spdk_bdev_io *bdev_io, bool success, void *cb_arg)
{
	struct ctx_redirect_req *ctx = cb_arg;
	struct spdk_bdev_io *orig_io = ctx->bdev_io;
	struct spdk_lvol *lvol = orig_io->bdev->ctxt;
	struct spdk_transfer_dev *tdev = lvol->tdev;
	struct vbdev_lvol_io *io_ctx = (struct vbdev_lvol_io *)orig_io->driver_ctx;
	int status = success ? SPDK_BDEV_IO_STATUS_SUCCESS : SPDK_BDEV_IO_STATUS_FAILED;

	/* Complete the original IO and then free the one that we created here*/
	__atomic_sub_fetch(&tdev->redirected_io_count, 1, __ATOMIC_SEQ_CST);
	if (!io_ctx->redirect_in_progress) {
		SPDK_ERRLOG("Double completion or use-after-complete for IO %p\n", orig_io);
		free(ctx);
		return;
	}

	io_ctx->redirect_in_progress = false;  // Clear flag

	if (status == SPDK_BDEV_IO_STATUS_SUCCESS) {
		spdk_bdev_io_complete(orig_io, status);
		spdk_bdev_free_io(bdev_io);
		free(ctx);
		return;
	}

	if (vbdev_lvol_io_is_nospace(bdev_io)) {
		/* The target's devices are out of space: a write error, not a broken redirect. */
		spdk_bdev_free_io(bdev_io);
		free(ctx);
		spdk_bdev_io_complete_nvme_status(orig_io, 0, SPDK_NVME_SCT_GENERIC,
						  SPDK_NVME_SC_CAPACITY_EXCEEDED);
		return;
	}

	// Failure path: trigger failover and resend original IO
	if (!lvol->redirect_failed) {
		SPDK_ERRLOG("FAILED IO on hub bdev. Starting failover.\n");
		spdk_lvol_rediret_io_change_state(lvol);
	}
	SPDK_ERRLOG("FAILED IO on hub bdev. redirected after migration.\n");
	spdk_bdev_io_complete(orig_io, status);
	spdk_bdev_free_io(bdev_io);  // Still safe here
	free(ctx);
}

static void
redirect_after_migrate_get_buf_cb(struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io, bool success)
{
	struct spdk_lvol *lvol = bdev_io->bdev->ctxt;	
	struct spdk_transfer_dev *tdev = lvol->tdev;
	struct spdk_bdev_ext_io_opts bdev_io_opts;
	struct spdk_io_channel *hub_ch;
	struct ctx_redirect_req *ctx;
	
	uint64_t offset = 0;
	COMBINE_OFFSET(offset, lvol->redirect_map_id, bdev_io->u.bdev.offset_blocks);

	if (!success) {
		SPDK_NOTICELOG("FAILED getbuf redirect blob: %" PRIu64 " blocks at LBA: %" PRIu64 " blocks CNT %" PRIu64 " and the type is %d \n",
		 			lvol->blob_id, bdev_io->u.bdev.offset_blocks, bdev_io->u.bdev.num_blocks, bdev_io->type);
		spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
		return;
	}

	if (tdev->state != HUBLVOL_CONNECTED) {
		SPDK_ERRLOG("ERROR on bdev_io submission! hubdev is not connected. start failover.\n");
		spdk_lvol_rediret_io_change_state(lvol);
		spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
		return;
	}

	ctx = calloc(1, sizeof(*ctx));
	if (!ctx) {
		SPDK_NOTICELOG("FAILED IO - Cannot allocate ctx for redirect IO. \n");
		spdk_lvol_rediret_io_change_state(lvol);
		spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
		return;
	}
	ctx->bdev_io = bdev_io;
	ctx->ch = ch;

	struct vbdev_lvol_io *lvol_io = (struct vbdev_lvol_io *)bdev_io->driver_ctx;
	lvol_io->ext_io_opts.size = sizeof(lvol_io->ext_io_opts);
	lvol_io->ext_io_opts.memory_domain = bdev_io->u.bdev.memory_domain;
	lvol_io->ext_io_opts.memory_domain_ctx = bdev_io->u.bdev.memory_domain_ctx;
	blob_ext_io_opts_to_bdev_opts(&bdev_io_opts, &lvol_io->ext_io_opts);

	hub_ch = spdk_tdev_get_hub_channel(tdev, spdk_get_thread());

	__atomic_add_fetch(&tdev->redirected_io_count, 1, __ATOMIC_SEQ_CST);

	int rc = spdk_bdev_readv_blocks_ext(tdev->desc, hub_ch, bdev_io->u.bdev.iovs, bdev_io->u.bdev.iovcnt, offset,
			       bdev_io->u.bdev.num_blocks, _pt_complete_io_after_migrate, ctx, &bdev_io_opts);
	if (rc != 0) {
		__atomic_sub_fetch(&tdev->redirected_io_count, 1, __ATOMIC_SEQ_CST);
		SPDK_ERRLOG("ERROR on bdev_io submission!\n");
		spdk_lvol_rediret_io_change_state(lvol);
		spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
		return;
		free(ctx);
	}
}

static void
vbdev_redirect_after_migrate(struct spdk_lvol *lvol, struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io) {	
	struct vbdev_lvol_io *lvol_io = (struct vbdev_lvol_io *)bdev_io->driver_ctx;
	struct spdk_transfer_dev *tdev = lvol->tdev;
	struct spdk_io_channel *hub_ch;
	struct ctx_redirect_req *ctx = NULL;
	struct spdk_bdev_ext_io_opts bdev_io_opts;
	int rc = 0;
	uint64_t offset = 0;
	COMBINE_OFFSET(offset, lvol->redirect_map_id, bdev_io->u.bdev.offset_blocks);

	SPDK_NOTICELOG("IO Migration - freezed blob: %" PRIu64 "  Lba: %" PRIu64 "  Cnt %" PRIu64 "  t %d \n",
			 				lvol->blob_id, bdev_io->u.bdev.offset_blocks, bdev_io->u.bdev.num_blocks, bdev_io->type);
	if (tdev->state == HUBLVOL_CONNECTED) {
		//TODO check the state for channel
		if (tdev->desc == NULL) {
			SPDK_ERRLOG("Hublvol desc is NULL. should not be.\n");
			spdk_lvol_rediret_io_change_state(lvol);
			spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
			return;
		}

		hub_ch = spdk_tdev_get_hub_channel(tdev, spdk_get_thread());
		if (!hub_ch) {		
			SPDK_NOTICELOG("Hublvol channel for redirec after migration is NULL.\n");
			spdk_lvol_rediret_io_change_state(lvol);
			spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
			return;
		}
		//TODO if we can not create ch from hub bdev
	} else {
		SPDK_NOTICELOG("Hublvol is not connected. we try to connect now but we will not wait and the failover will started.\n");
		spdk_lvol_rediret_io_change_state(lvol);
		spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
		return;
	}

	if (bdev_io->type != SPDK_BDEV_IO_TYPE_READ) {
		ctx = calloc(1, sizeof(*ctx));
		if (!ctx) {
			SPDK_NOTICELOG("FAILED IO - Cannot allocate ctx for redirect IO. \n");
			spdk_lvol_rediret_io_change_state(lvol);
			spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
			return;
		}
		__atomic_add_fetch(&tdev->redirected_io_count, 1, __ATOMIC_SEQ_CST);
		ctx->bdev_io = bdev_io;
		ctx->ch = ch;
	}

	lvol_io->redirect_in_progress = true;	
	switch (bdev_io->type) {
	case SPDK_BDEV_IO_TYPE_READ:
		spdk_bdev_io_get_buf(bdev_io, redirect_after_migrate_get_buf_cb,
				     bdev_io->u.bdev.num_blocks * bdev_io->bdev->blocklen);
		break;
	case SPDK_BDEV_IO_TYPE_WRITE:
		lvol_io->ext_io_opts.size = sizeof(lvol_io->ext_io_opts);
		lvol_io->ext_io_opts.memory_domain = bdev_io->u.bdev.memory_domain;
		lvol_io->ext_io_opts.memory_domain_ctx = bdev_io->u.bdev.memory_domain_ctx;
		blob_ext_io_opts_to_bdev_opts(&bdev_io_opts, &lvol_io->ext_io_opts);
		rc = spdk_bdev_writev_blocks_ext(tdev->desc, hub_ch, bdev_io->u.bdev.iovs,
						 bdev_io->u.bdev.iovcnt, offset, bdev_io->u.bdev.num_blocks,
						  _pt_complete_io_after_migrate, ctx, &bdev_io_opts);
		break;
	case SPDK_BDEV_IO_TYPE_WRITE_ZEROES:
		rc = spdk_bdev_write_zeroes_blocks(tdev->desc, hub_ch, offset,
						   bdev_io->u.bdev.num_blocks,
						   _pt_complete_io_after_migrate, ctx);
		break;
	case SPDK_BDEV_IO_TYPE_UNMAP:
		rc = spdk_bdev_unmap_blocks(tdev->desc, hub_ch, offset,
					    bdev_io->u.bdev.num_blocks,
					    _pt_complete_io_after_migrate, ctx);
		break;
	default:
		SPDK_INFOLOG(vbdev_lvol, "lvol: unsupported I/O type %d\n", bdev_io->type);
		spdk_lvol_rediret_io_change_state(lvol);
		spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
		return;
	}

	if (rc != 0) {
		__atomic_sub_fetch(&tdev->redirected_io_count, 1, __ATOMIC_SEQ_CST);
		SPDK_ERRLOG("ERROR on bdev_io submission!\n");
		spdk_lvol_rediret_io_change_state(lvol);
		spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);		
		if (ctx) {
			free(ctx);
		}
	}
	return;
}


/*
 * Synchronous replication: the pair of a mirrored lvol.
 *
 * The pair owns the descriptor of the remote bdev and one slot per SPDK thread.
 * A slot keeps that thread's channel of the remote bdev from its first mirrored
 * write until stop: in this fork spdk_put_io_channel logs on every call and
 * spdk_get_io_channel takes a process-wide mutex, so a channel taken and dropped
 * per IO would be what a benchmark of the mirror measures.
 */
#ifndef LVOL_SYNC_MAX_THREADS
/* slots are indexed by spdk_thread_get_id(); the unit test defines a small one */
#define LVOL_SYNC_MAX_THREADS 256
#endif

/* touched ONLY by the thread it belongs to */
struct lvol_sync_slot {
	/* spdk_bdev_get_io_channel(pair->desc), taken on first use */
	struct spdk_io_channel	*remote_ch;
	/* this thread's mirrored writes between submit and completion */
	uint32_t		inflight;
	/* the stop walk has passed this thread */
	bool			released;
};

struct lvol_sync_pair {
	struct spdk_bdev_desc	*desc;		/* remote bdev; opened and closed on thread */
	struct spdk_thread	*thread;	/* the thread start ran on */
	uint64_t		off_base;	/* 0, or (uint64_t)map_id << 48 */
	uint64_t		write_flag;	/* 0, or SPDK_LVOL_HUB_DATA_ONLY */
	uint16_t		map_id;		/* 0 in namespace mode */
	bool			remote_gone;	/* atomic: the remote bdev was removed */
	/* atomic: 1 for the stop walk + 1 per slot that holds a channel */
	uint32_t		refs;
	uint64_t		remote_errors;	/* atomic */
	spdk_lvol_op_complete	stop_cb;
	void			*stop_arg;
	struct lvol_sync_slot	slots[LVOL_SYNC_MAX_THREADS];
};

/* The descriptor stays open after a REMOVE, so the removed bdev stays pending
 * until stop closes it; every mirrored write fails meanwhile. */
static void
lvol_sync_remote_event_cb(enum spdk_bdev_event_type type, struct spdk_bdev *bdev, void *ctx)
{
	struct lvol_sync_pair *pair = ctx;

	if (type != SPDK_BDEV_EVENT_REMOVE) {
		return;
	}
	SPDK_WARNLOG("sync replication: remote bdev %s removed, mirrored writes fail until stop\n",
		     spdk_bdev_get_name(bdev));
	__atomic_store_n(&pair->remote_gone, true, __ATOMIC_RELEASE);
}

static void
lvol_sync_pair_finish(void *ctx)
{
	struct lvol_sync_pair *pair = ctx;

	spdk_bdev_close(pair->desc);
	pair->stop_cb(pair->stop_arg, 0);
	free(pair);
}

/* The descriptor is closed on the thread that opened it, whoever drops the last
 * reference: the stop walk's completion or the last write of a released slot. */
static void
lvol_sync_pair_put(struct lvol_sync_pair *pair)
{
	if (__atomic_sub_fetch(&pair->refs, 1, __ATOMIC_ACQ_REL) != 0) {
		return;
	}
	if (spdk_get_thread() == pair->thread) {
		lvol_sync_pair_finish(pair);
	} else {
		spdk_thread_send_msg(pair->thread, lvol_sync_pair_finish, pair);
	}
}

/*
 * Let a slot go after one of its mirrored writes: the last write of a slot the
 * stop walk has passed puts the thread's channel and drops the slot's reference.
 * That can be the pair's last reference: the pair may be freed and stop's cb_fn
 * called before this returns, so the caller does everything it needs the pair
 * for (counting a remote failure, completing the host IO) first and touches
 * neither the pair nor the slot afterwards. Called on the slot's thread.
 */
static void
lvol_sync_slot_put(struct lvol_sync_pair *pair, struct lvol_sync_slot *slot)
{
	assert(slot->inflight > 0);
	if (--slot->inflight != 0 || !slot->released) {
		return;
	}
	spdk_put_io_channel(slot->remote_ch);
	slot->remote_ch = NULL;
	lvol_sync_pair_put(pair);
}

/*
 * A mirrored IO whose remote leg failed, or could not be sent. It fails the host
 * IO without lvol_op_comp: its error branch starts the leader-loss handling, and
 * a failure of the remote leg is the target cluster's, not this lvstore's.
 */
static void
lvol_sync_remote_failure(struct lvol_sync_pair *pair, struct spdk_bdev_io *bdev_io)
{
	struct spdk_lvol *lvol = bdev_io->bdev->ctxt;

	__atomic_sub_fetch(&lvol->lvol_store->current_io_t, 1, __ATOMIC_SEQ_CST);
	__atomic_add_fetch(&pair->remote_errors, 1, __ATOMIC_RELAXED);
	spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
}

/* Both legs complete on the submitting thread, so sync_pending needs no atomics. */
static void
lvol_sync_leg_done(struct spdk_bdev_io *bdev_io)
{
	struct vbdev_lvol_io *lvol_io = (struct vbdev_lvol_io *)bdev_io->driver_ctx;
	struct lvol_sync_pair *pair = lvol_io->sync_pair;
	struct lvol_sync_slot *slot = lvol_io->sync_slot;

	if (--lvol_io->sync_pending != 0) {
		return;
	}
	if (lvol_io->sync_local_rc != 0) {
		/* a local failure is handled as it is without a mirror */
		lvol_op_comp(bdev_io, lvol_io->sync_local_rc);
	} else if (lvol_io->sync_remote_failed) {
		lvol_sync_remote_failure(pair, bdev_io);
	} else {
		lvol_op_comp(bdev_io, 0);
	}
	/* may free the pair (see lvol_sync_slot_put): nothing touches it afterwards */
	lvol_sync_slot_put(pair, slot);
}

static void
lvol_sync_remote_cpl(struct spdk_bdev_io *remote_io, bool success, void *cb_arg)
{
	struct spdk_bdev_io *bdev_io = cb_arg;
	struct vbdev_lvol_io *lvol_io = (struct vbdev_lvol_io *)bdev_io->driver_ctx;

	lvol_io->sync_remote_failed = !success;
	spdk_bdev_free_io(remote_io);
	lvol_sync_leg_done(bdev_io);
}

static void
lvol_sync_local_cpl(void *cb_arg, int bserrno)
{
	struct spdk_bdev_io *bdev_io = cb_arg;
	struct vbdev_lvol_io *lvol_io = (struct vbdev_lvol_io *)bdev_io->driver_ctx;

	lvol_io->sync_local_rc = bserrno;
	lvol_sync_leg_done(bdev_io);
}

/*
 * A write, write-zeroes or unmap of a mirrored lvol: the remote leg is sent first,
 * then the same blob call as without a mirror, and the host IO completes when both
 * have. A remote leg that cannot be sent fails the host IO before the blob is
 * touched. Either leg may complete inline, the whole IO included, so nothing
 * touches bdev_io once the local leg is submitted.
 */
static void
lvol_sync_submit(struct spdk_lvol *lvol, struct lvol_sync_pair *pair, struct spdk_io_channel *ch,
		 struct spdk_bdev_io *bdev_io)
{
	struct vbdev_lvol_io *lvol_io = (struct vbdev_lvol_io *)bdev_io->driver_ctx;
	uint64_t tid = spdk_thread_get_id(spdk_get_thread());
	uint64_t offset = pair->off_base | bdev_io->u.bdev.offset_blocks;
	struct spdk_bdev_ext_io_opts bdev_io_opts;
	struct lvol_sync_slot *slot;
	int rc;

	if (tid >= LVOL_SYNC_MAX_THREADS || __atomic_load_n(&pair->remote_gone, __ATOMIC_ACQUIRE)) {
		lvol_sync_remote_failure(pair, bdev_io);
		return;
	}
	slot = &pair->slots[tid];
	if (slot->released) {
		lvol_sync_remote_failure(pair, bdev_io);
		return;
	}
	if (slot->remote_ch == NULL) {
		/* nothing is cached on failure: the thread's next write tries again */
		slot->remote_ch = spdk_bdev_get_io_channel(pair->desc);
		if (slot->remote_ch == NULL) {
			lvol_sync_remote_failure(pair, bdev_io);
			return;
		}
		__atomic_add_fetch(&pair->refs, 1, __ATOMIC_ACQ_REL);
	}
	slot->inflight++;

	lvol_io->sync_pair = pair;
	lvol_io->sync_slot = slot;
	lvol_io->sync_pending = 2;
	lvol_io->sync_local_rc = 0;
	lvol_io->sync_remote_failed = false;

	/* Only a write carries the data-only bit: the receivers of write-zeroes and
	 * unmap would take it for part of the offset. */
	switch (bdev_io->type) {
	case SPDK_BDEV_IO_TYPE_WRITE:
		lvol_io->ext_io_opts.size = sizeof(lvol_io->ext_io_opts);
		lvol_io->ext_io_opts.memory_domain = bdev_io->u.bdev.memory_domain;
		lvol_io->ext_io_opts.memory_domain_ctx = bdev_io->u.bdev.memory_domain_ctx;
		blob_ext_io_opts_to_bdev_opts(&bdev_io_opts, &lvol_io->ext_io_opts);
		rc = spdk_bdev_writev_blocks_ext(pair->desc, slot->remote_ch, bdev_io->u.bdev.iovs,
						 bdev_io->u.bdev.iovcnt, offset | pair->write_flag,
						 bdev_io->u.bdev.num_blocks, lvol_sync_remote_cpl, bdev_io,
						 &bdev_io_opts);
		break;
	case SPDK_BDEV_IO_TYPE_WRITE_ZEROES:
		rc = spdk_bdev_write_zeroes_blocks(pair->desc, slot->remote_ch, offset,
						   bdev_io->u.bdev.num_blocks, lvol_sync_remote_cpl, bdev_io);
		break;
	case SPDK_BDEV_IO_TYPE_UNMAP:
		rc = spdk_bdev_unmap_blocks(pair->desc, slot->remote_ch, offset,
					    bdev_io->u.bdev.num_blocks, lvol_sync_remote_cpl, bdev_io);
		break;
	default:
		assert(false);
		rc = -EINVAL;
		break;
	}
	if (rc != 0) {
		lvol_sync_remote_failure(pair, bdev_io);
		lvol_sync_slot_put(pair, slot);
		return;
	}

	switch (bdev_io->type) {
	case SPDK_BDEV_IO_TYPE_WRITE:
		spdk_blob_io_writev_ext(lvol->blob, ch, bdev_io->u.bdev.iovs, bdev_io->u.bdev.iovcnt,
					bdev_io->u.bdev.offset_blocks, bdev_io->u.bdev.num_blocks,
					lvol_sync_local_cpl, bdev_io, &lvol_io->ext_io_opts);
		break;
	case SPDK_BDEV_IO_TYPE_WRITE_ZEROES:
		spdk_blob_io_write_zeroes(lvol->blob, ch, bdev_io->u.bdev.offset_blocks,
					  bdev_io->u.bdev.num_blocks, lvol_sync_local_cpl, bdev_io);
		break;
	default:
		spdk_blob_io_unmap(lvol->blob, ch, bdev_io->u.bdev.offset_blocks,
				   bdev_io->u.bdev.num_blocks, lvol_sync_local_cpl, bdev_io);
		break;
	}
}

/* Stop walk, on every thread: a thread's slot is released here, its channel put
 * now when no write of it is in flight, otherwise by its last write. */
static void
lvol_sync_release_slot(void *ctx)
{
	struct lvol_sync_pair *pair = ctx;
	uint64_t tid = spdk_thread_get_id(spdk_get_thread());
	struct lvol_sync_slot *slot;

	if (tid >= LVOL_SYNC_MAX_THREADS) {
		return;
	}
	slot = &pair->slots[tid];
	slot->released = true;
	if (slot->remote_ch != NULL && slot->inflight == 0) {
		spdk_put_io_channel(slot->remote_ch);
		slot->remote_ch = NULL;
		lvol_sync_pair_put(pair);
	}
}

/* Every thread has passed a message boundary since sync_pair was cleared, so
 * none is still inside a submit that loaded the pair: drop the walk's reference. */
static void
lvol_sync_walk_done(void *ctx)
{
	lvol_sync_pair_put(ctx);
}

int
vbdev_lvol_sync_start(struct spdk_lvol *lvol, const char *remote_bdev, uint32_t lvol_id)
{
	struct spdk_lvol_store *lvs = lvol->lvol_store;
	struct lvol_sync_pair *pair;
	struct spdk_bdev *rb;
	int rc;

	if (lvol->hublvol) {
		return -EINVAL;
	}
	if (lvol_id >= SPDK_COUNTOF(lvs->lvol_map.lvol)) {
		return -EINVAL;
	}
	if (!lvs->leader) {
		return -EPERM;
	}
	if (__atomic_load_n(&lvol->sync_pair, __ATOMIC_ACQUIRE) != NULL) {
		return -EEXIST;
	}

	pair = calloc(1, sizeof(*pair));
	if (pair == NULL) {
		return -ENOMEM;
	}
	pair->refs = 1;
	pair->thread = spdk_get_thread();

	rc = spdk_bdev_open_ext(remote_bdev, true, lvol_sync_remote_event_cb, pair, &pair->desc);
	if (rc != 0) {
		SPDK_ERRLOG("sync replication of %s: cannot open remote bdev %s: %s\n",
			    lvol->unique_id, remote_bdev, spdk_strerror(-rc));
		free(pair);
		return -ENODEV;
	}

	/* In hublvol mode the lvol's offsets must stay below the data-only bit,
	 * which the receiver strips; the hublvol's own block count is UINT64_MAX. */
	rb = spdk_bdev_desc_get_bdev(pair->desc);
	if (rb == lvol->bdev || rb->blocklen != lvol->bdev->blocklen ||
	    (lvol_id == 0 && rb->blockcnt != lvol->bdev->blockcnt) ||
	    (lvol_id != 0 && lvol->bdev->blockcnt >= SPDK_LVOL_HUB_DATA_ONLY)) {
		SPDK_ERRLOG("sync replication of %s: remote bdev %s does not fit (blocklen %" PRIu32
			    ", blockcnt %" PRIu64 ")\n", lvol->unique_id, remote_bdev,
			    rb->blocklen, rb->blockcnt);
		spdk_bdev_close(pair->desc);
		free(pair);
		return -EINVAL;
	}

	if (lvol_id != 0) {
		pair->off_base = (uint64_t)lvol_id << ID_SHIFT_AMOUNT;
		pair->write_flag = SPDK_LVOL_HUB_DATA_ONLY;
		pair->map_id = lvol_id;
	}

	__atomic_store_n(&lvol->sync_pair, pair, __ATOMIC_RELEASE);
	SPDK_NOTICELOG("sync replication of %s to %s started (%s mode, lvol_id %" PRIu32 ")\n",
		       lvol->unique_id, remote_bdev, lvol_id ? "hublvol" : "namespace", lvol_id);
	return 0;
}

int
vbdev_lvol_sync_stop(struct spdk_lvol *lvol, spdk_lvol_op_complete cb_fn, void *cb_arg)
{
	struct lvol_sync_pair *pair = __atomic_load_n(&lvol->sync_pair, __ATOMIC_ACQUIRE);

	if (pair == NULL) {
		return -ENOENT;
	}
	pair->stop_cb = cb_fn;
	pair->stop_arg = cb_arg;
	/* new writes take the plain local path from here on */
	__atomic_store_n(&lvol->sync_pair, NULL, __ATOMIC_RELEASE);
	SPDK_NOTICELOG("sync replication of %s: stopping (%" PRIu64 " remote errors)\n",
		       lvol->unique_id, __atomic_load_n(&pair->remote_errors, __ATOMIC_RELAXED));
	spdk_for_each_thread(lvol_sync_release_slot, pair, lvol_sync_walk_done);
	return 0;
}

/*
 * The "sync_replication" object of the lvol's bdev info, written only while the
 * lvol is mirrored. The acquire load alone would not keep the pair alive: what
 * does is that bdev info is dumped on the app thread, which is pair->thread,
 * the one thread where stop clears sync_pair and where the pair is freed.
 */
static void
vbdev_lvol_sync_dump_info_json(struct spdk_lvol *lvol, struct spdk_json_write_ctx *w)
{
	struct lvol_sync_pair *pair = __atomic_load_n(&lvol->sync_pair, __ATOMIC_ACQUIRE);

	if (pair == NULL) {
		return;
	}
	spdk_json_write_named_object_begin(w, "sync_replication");
	spdk_json_write_named_string(w, "mode", pair->map_id ? "hublvol" : "namespace");
	spdk_json_write_named_string(w, "remote_bdev",
				     spdk_bdev_get_name(spdk_bdev_desc_get_bdev(pair->desc)));
	spdk_json_write_named_uint32(w, "lvol_id", pair->map_id);
	spdk_json_write_named_bool(w, "remote_gone",
				   __atomic_load_n(&pair->remote_gone, __ATOMIC_ACQUIRE));
	spdk_json_write_named_uint64(w, "remote_errors",
				     __atomic_load_n(&pair->remote_errors, __ATOMIC_RELAXED));
	spdk_json_write_object_end(w);
}

/*
 * Two-node arbitration (review on #76, point 3): after a fence, incoming IO must not
 * start a leadership takeover (an lvstore update on failover); only the control plane
 * gives the LVS its leadership back (bdev_lvol_set_leader). Until then IO that would
 * need this node to lead completes with an ANA-inaccessible path error, so the host
 * retries on the path of the node that leads.
 */
static bool
vbdev_lvol_ha_takeover_rejected(struct spdk_lvol_store *lvs, struct spdk_lvol *lvol,
				struct spdk_bdev_io *bdev_io)
{
	if ((lvs->leader && lvol->leader) || !spdk_lvs_ha_takeover_blocked(lvs)) {
		return false;
	}
	spdk_bdev_io_complete_nvme_status(bdev_io, 0, SPDK_NVME_SCT_PATH,
					  SPDK_NVME_SC_ASYMMETRIC_ACCESS_INACCESSIBLE);
	return true;
}

static void
vbdev_hublvol_submit_request(struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io) {
	struct spdk_lvol *lvol = bdev_io->bdev->ctxt;
	struct spdk_lvol_store *lvs = lvol->lvol_store;
	uint64_t offset =  bdev_io->u.bdev.offset_blocks;
	bool io_type = check_IO_type(bdev_io->type);
	uint16_t id = EXTRACT_ID(offset);
	if (id == 0) {
		SPDK_ERRLOG("HUBLVOL - orglvol in none due to zero id - blob: %" PRIu64 "  "
							"Lba: %" PRIu64 "  Cnt %" PRIu64 "  t %d \n",
							lvol->blob_id, offset, bdev_io->u.bdev.num_blocks, bdev_io->type);
		__atomic_sub_fetch(&lvs->current_io_t, 1, __ATOMIC_SEQ_CST);
		spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
		return;
	}

	struct spdk_lvol *org_lvol = lvs->lvol_map.lvol[id];
	offset = ADJUST_OFFSET(offset);

	if (org_lvol == NULL) {
		SPDK_ERRLOG("FAILED - orglvol is none - blob map id: %" PRIu16 "  "
								"Lba: %" PRIu64 "  Cnt %" PRIu64 "  t %d \n",
								id, offset, bdev_io->u.bdev.num_blocks, bdev_io->type);
		__atomic_sub_fetch(&lvs->current_io_t, 1, __ATOMIC_SEQ_CST);
		spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
		return;
	}

	if (io_type && vbdev_lvol_ha_takeover_rejected(lvs, org_lvol, bdev_io)) {
		__atomic_sub_fetch(&lvs->current_io_t, 1, __ATOMIC_SEQ_CST);
		return;
	}

	if (!lvs->leader) {
		SPDK_ERRLOG("FAILED - receive io for hublvol in nonleader mode  - blob map id: %" PRIu16 "  "
										"Lba: %" PRIu64 "  Cnt %" PRIu64 "  t %d \n",
										id, offset, bdev_io->u.bdev.num_blocks, bdev_io->type);
		if (spdk_lvs_nonleader_timeout(lvs)) {
			if (io_type) {
				SPDK_NOTICELOG("FAILED IO-TO change leader - blob: %" PRIu64 "  "
								"Lba: %" PRIu64 "  Cnt %" PRIu64 "  t %d \n",
								org_lvol->blob_id, bdev_io->u.bdev.offset_blocks,
								bdev_io->u.bdev.num_blocks, bdev_io->type);
			}
			__atomic_sub_fetch(&lvs->current_io_t, 1, __ATOMIC_SEQ_CST);
			spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
			return;
		}

		if (!lvs->update_in_progress) {
			if (io_type) {
				spdk_lvs_check_active_process(lvs, org_lvol, (uint8_t)bdev_io->type);
			}
		}
	}

	if (!org_lvol->leader && !org_lvol->update_in_progress) {
		if (io_type) {
			spdk_lvol_update_on_failover(lvs, org_lvol, true);
		}
	}

	switch (bdev_io->type) {
	case SPDK_BDEV_IO_TYPE_READ:
		spdk_bdev_io_get_buf(bdev_io, hublvol_get_buf_cb,
				     bdev_io->u.bdev.num_blocks * bdev_io->bdev->blocklen);
		break;
	case SPDK_BDEV_IO_TYPE_WRITE:
		if (lvs->read_only) {
			spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
			return;
		}
		hublvol_write(org_lvol, ch, bdev_io);
		break;
	case SPDK_BDEV_IO_TYPE_UNMAP:
		hublvol_unmap(org_lvol, ch, bdev_io);
		break;
	case SPDK_BDEV_IO_TYPE_WRITE_ZEROES:
		if (lvs->read_only) {
			spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
			return;
		}
		hublvol_write_zeroes(org_lvol, ch, bdev_io);
		break;
	default:
		SPDK_ERRLOG("lvol: unsupported I/O type %d\n", bdev_io->type);
		spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
		return;
	}
	return;
}

static void
vbdev_lvol_dequeue_io(void *cb_arg)
{
	struct spdk_migrate_io *migrate_io = cb_arg;
	vbdev_lvol_submit_request(migrate_io->ch, migrate_io->bdev_io);
	free(migrate_io);
}

static void
vbdev_lvol_submit_request(struct spdk_io_channel *ch, struct spdk_bdev_io *bdev_io)
{
	struct spdk_lvol *lvol = bdev_io->bdev->ctxt;
	struct spdk_lvol_store *lvs = lvol->lvol_store;
	bool io_type = check_IO_type(bdev_io->type);
	enum freeze_io_result result;

	/* A reservation command of another node. The nvmf target submits I/O passthru
	 * through spdk_bdev_nvme_iov_passthru_md, which gates on NVME_IO support but
	 * arrives here as NVME_IOV_MD with the data in iovs; a local caller of
	 * spdk_bdev_nvme_io_passthru arrives as NVME_IO. */
	if (spdk_unlikely(bdev_io->type == SPDK_BDEV_IO_TYPE_NVME_IO ||
			  bdev_io->type == SPDK_BDEV_IO_TYPE_NVME_IOV_MD)) {
		vbdev_lvol_hub_resv_request(lvol, bdev_io);
		return;
	}

	if (lvol->freezed && io_type) {
		result = spdk_lvol_freeze_io(lvol, ch, bdev_io, vbdev_lvol_dequeue_io);
		switch (result) {
		case FREEZE_IO_QUEUED:
			return;

		case FREEZE_IO_NOT_FROZEN:
			// Unfreeze happened between the initial check and acquiring the mutex. Continue normal submission.
			break;

		case FREEZE_IO_NOMEM:
			SPDK_ERRLOG("Failed to queue I/O while lvol is frozen: ""blob=%" PRIu64 " lba=%" PRIu64
				    " blocks=%" PRIu64 " type=%d\n", lvol->blob_id, bdev_io->u.bdev.offset_blocks,
				    bdev_io->u.bdev.num_blocks, bdev_io->type);
			spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
			return;
		}
	}

	if (lvol->redirect_io) {
		if (io_type) {
			if (lvol->redirect_failed) {
				spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
				return;
			}
			vbdev_redirect_after_migrate(lvol, ch, bdev_io);
			return;
		}
	}

	// spdk_add_stat_ext(ch);
	if (lvs->node_role == NODE_TERTIARY && (!lvs->leader && !lvs->update_in_progress) && !lvs->skip_redirecting ) {
		if (io_type) {
			__atomic_add_fetch(&lvs->current_io, 1, __ATOMIC_SEQ_CST);
			vbdev_redirect_request_to_hublvol(lvol, ch, bdev_io, false);
			return;
		}
	}

	// spdk_add_stat_ext(ch);
	if (lvs->node_role == NODE_SECONDARY && (!lvs->leader && !lvs->update_in_progress) && !lvs->skip_redirecting ) {
		if (io_type) {
			__atomic_add_fetch(&lvs->current_io, 1, __ATOMIC_SEQ_CST);
			vbdev_redirect_request_to_hublvol(lvol, ch, bdev_io, lvol->hublvol);
			return;
		}
	}

	if (lvs->node_role != NODE_TERTIARY && lvol->hublvol) {
		__atomic_add_fetch(&lvs->current_io, 1, __ATOMIC_SEQ_CST);
		__atomic_add_fetch(&lvs->current_io_t, 1, __ATOMIC_SEQ_CST);
		vbdev_hublvol_submit_request(ch, bdev_io);
		return;
	}

	if (io_type && vbdev_lvol_ha_takeover_rejected(lvs, lvol, bdev_io)) {
		return;
	}

	if (!lvs->leader) {
		if (spdk_lvs_nonleader_timeout(lvs)) {
			if (io_type) {
				SPDK_NOTICELOG("FAILED IO-TO change leader - blob: %" PRIu64 "  "
								"Lba: %" PRIu64 "  Cnt %" PRIu64 "  t %d \n",
								lvol->blob_id, bdev_io->u.bdev.offset_blocks,
								bdev_io->u.bdev.num_blocks, bdev_io->type);
			}
			spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
			return;
		}

		if (!lvs->update_in_progress) {			
			if (io_type) {
				spdk_lvs_check_active_process(lvs, lvol, (uint8_t)bdev_io->type);
				if (lvs->node_role != NODE_PRIMARY && !lvs->skip_redirecting) {
					SPDK_NOTICELOG("2- Lvolstore %s: we should redirecting the IO\n", lvs->name);
					vbdev_lvol_submit_request(ch, bdev_io);
					return;
				}
			}
		}
	}

	if (!lvol->leader && !lvol->update_in_progress) {
		if (io_type) {
			spdk_lvol_update_on_failover(lvs, lvol, true);
			if (lvs->node_role != NODE_PRIMARY && !lvs->skip_redirecting && !lvs->leader) {
				SPDK_NOTICELOG("3- Lvolstore %s: we should redirecting the IO\n", lvs->name);
				vbdev_lvol_submit_request(ch, bdev_io);
				return;
			}
		}
	}

	__atomic_add_fetch(&lvs->current_io_t, 1, __ATOMIC_SEQ_CST);

	if (lvol->failed_on_update || lvs->failed_on_update) {
		if (io_type) {
			SPDK_NOTICELOG("FAILED IO - update failed blob: %" PRIu64 "  Lba: %" PRIu64 "  Cnt %" PRIu64 "  t %d \n",
		 				lvol->blob_id, bdev_io->u.bdev.offset_blocks, bdev_io->u.bdev.num_blocks, bdev_io->type);
		}
		__atomic_sub_fetch(&lvs->current_io_t, 1, __ATOMIC_SEQ_CST);
		spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
		return;
	}

	switch (bdev_io->type) {
	case SPDK_BDEV_IO_TYPE_READ:
		spdk_bdev_io_get_buf(bdev_io, lvol_get_buf_cb,
				     bdev_io->u.bdev.num_blocks * bdev_io->bdev->blocklen);
		break;
	case SPDK_BDEV_IO_TYPE_WRITE:
		if (lvs->read_only) {
			__atomic_sub_fetch(&lvs->current_io_t, 1, __ATOMIC_SEQ_CST);
			spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
			return;
		}
		lvol_write(lvol, ch, bdev_io);
		break;
	case SPDK_BDEV_IO_TYPE_RESET:
		lvol_reset(bdev_io);
		break;
	case SPDK_BDEV_IO_TYPE_UNMAP:
		lvol_unmap(lvol, ch, bdev_io);
		break;
	case SPDK_BDEV_IO_TYPE_WRITE_ZEROES:
		if (lvs->read_only) {
			__atomic_sub_fetch(&lvs->current_io_t, 1, __ATOMIC_SEQ_CST);
			spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
			return;
		}
		lvol_write_zeroes(lvol, ch, bdev_io);
		break;
	case SPDK_BDEV_IO_TYPE_SEEK_DATA:
		lvol_seek_data(lvol, bdev_io);
		break;
	case SPDK_BDEV_IO_TYPE_SEEK_HOLE:
		lvol_seek_hole(lvol, bdev_io);
		break;
	default:
		SPDK_INFOLOG(vbdev_lvol, "lvol: unsupported I/O type %d\n", bdev_io->type);
		__atomic_sub_fetch(&lvs->current_io_t, 1, __ATOMIC_SEQ_CST);
		spdk_bdev_io_complete(bdev_io, SPDK_BDEV_IO_STATUS_FAILED);
		return;
	}
	return;
}

static int
vbdev_lvol_get_memory_domains(void *ctx, struct spdk_memory_domain **domains, int array_size)
{
	struct spdk_lvol *lvol = ctx;
	struct spdk_bdev *base_bdev, *esnap_bdev;
	struct spdk_bs_dev *bs_dev;
	struct spdk_lvol_store *lvs;
	int base_cnt, esnap_cnt;

	lvs = lvol->lvol_store;
	base_bdev = lvs->bs_dev->get_base_bdev(lvol->lvol_store->bs_dev);

	base_cnt = spdk_bdev_get_memory_domains(base_bdev, domains, array_size);
	if (base_cnt < 0) {
		return base_cnt;
	}

	if (lvol->blob == NULL) {
		/*
		 * This is probably called due to an open happening during blobstore load. Another
		 * open will follow shortly that has lvol->blob set.
		 */
		return -EAGAIN;
	}

	if (!spdk_blob_is_esnap_clone(lvol->blob)) {
		return base_cnt;
	}

	bs_dev = spdk_blob_get_esnap_bs_dev(lvol->blob);
	if (bs_dev == NULL) {
		assert(false);
		SPDK_ERRLOG("lvol %s is an esnap clone but has no esnap device\n", lvol->unique_id);
		return base_cnt;
	}

	if (bs_dev->get_base_bdev == NULL) {
		/*
		 * If this were a blob_bdev, we wouldn't be here. We are probably here because an
		 * lvol bdev is being registered with spdk_bdev_register() before the external
		 * snapshot bdev is loaded. Ideally, the load of a missing esnap would trigger an
		 * event that causes the lvol bdev's memory domain information to be updated.
		 */
		return base_cnt;
	}

	esnap_bdev = bs_dev->get_base_bdev(bs_dev);
	if (esnap_bdev == NULL) {
		/*
		 * The esnap bdev has not yet been loaded. Anyone that has opened at this point may
		 * miss out on using memory domains if base_cnt is zero.
		 */
		SPDK_NOTICELOG("lvol %s reporting %d memory domains, not including missing esnap\n",
			       lvol->unique_id, base_cnt);
		return base_cnt;
	}

	if (base_cnt < array_size) {
		array_size -= base_cnt;
		domains += base_cnt;
	} else {
		array_size = 0;
		domains = NULL;
	}

	esnap_cnt = spdk_bdev_get_memory_domains(esnap_bdev, domains, array_size);
	if (esnap_cnt <= 0) {
		return base_cnt;
	}

	return base_cnt + esnap_cnt;
}

static struct spdk_bdev_fn_table vbdev_lvol_fn_table = {
	.destruct		= vbdev_lvol_unregister,
	.io_type_supported	= vbdev_lvol_io_type_supported,
	.submit_request		= vbdev_lvol_submit_request,
	.get_io_channel		= vbdev_lvol_get_io_channel,
	.dump_info_json		= vbdev_lvol_dump_info_json,
	.write_config_json	= vbdev_lvol_write_config_json,
	.get_memory_domains	= vbdev_lvol_get_memory_domains,
};

static void
lvol_destroy_cb(void *cb_arg, int bdeverrno)
{
}

static void
_create_lvol_disk_destroy_cb(void *cb_arg, int bdeverrno)
{
	struct spdk_lvol *lvol = cb_arg;

	if (bdeverrno < 0) {
		SPDK_ERRLOG("Could not unregister bdev for lvol %s\n",
			    lvol->unique_id);
		return;
	}

	spdk_lvol_destroy(lvol, lvol_destroy_cb, NULL);
}

static void
_create_lvol_disk_unload_cb(void *cb_arg, int bdeverrno)
{
	struct spdk_lvol *lvol = cb_arg;

	if (bdeverrno < 0) {
		SPDK_ERRLOG("Could not unregister bdev for lvol %s\n",
			    lvol->unique_id);
		return;
	}

	/* The blob is closed (vbdev_lvol_unregister), but its entry in the snapshot
	 * tree stays; on a non-leader it is dropped when its snapshot is deleted
	 * (spdk_bs_drop_unopened_clone_entries). */
	SPDK_NOTICELOG("lvol %s (blob 0x%" PRIx64 ") was not exposed: it stays in the snapshot tree "
		       "without an open blob\n", lvol->unique_id, lvol->blob_id);
	TAILQ_REMOVE(&lvol->lvol_store->lvols, lvol, link);
	free(lvol);
}

static int
_create_lvol_disk(struct spdk_lvol *lvol, bool destroy)
{
	struct spdk_bdev *bdev;
	struct lvol_bdev *lvol_bdev;
	struct lvol_store_bdev *lvs_bdev;
	uint64_t total_size;
	unsigned char *alias;
	int rc;

	if (spdk_lvol_is_degraded(lvol)) {
		SPDK_NOTICELOG("lvol %s: blob is degraded: deferring bdev creation\n",
			       lvol->unique_id);
		return 0;
	}

	lvs_bdev = vbdev_get_lvs_bdev_by_lvs(lvol->lvol_store);
	if (lvs_bdev == NULL) {
		SPDK_ERRLOG("No spdk lvs-bdev pair found for lvol %s\n", lvol->unique_id);
		assert(false);
		return -ENODEV;
	}

	lvol_bdev = calloc(1, sizeof(struct lvol_bdev));
	if (!lvol_bdev) {
		SPDK_ERRLOG("Cannot alloc memory for lvol bdev\n");
		return -ENOMEM;
	}

	lvol_bdev->lvol = lvol;
	lvol_bdev->lvs_bdev = lvs_bdev;

	bdev = &lvol_bdev->bdev;
	bdev->name = lvol->unique_id;
	bdev->product_name = "Logical Volume";
	bdev->blocklen = spdk_bs_get_io_unit_size(lvol->lvol_store->blobstore);
	if (!lvol->hublvol) {
		total_size = spdk_blob_get_num_clusters(lvol->blob) *
				spdk_bs_get_cluster_size(lvol->lvol_store->blobstore);
		assert((total_size % bdev->blocklen) == 0);
		bdev->blockcnt = total_size / bdev->blocklen;
	} else {
		bdev->blockcnt = UINT64_MAX;
	}
	bdev->uuid = lvol->uuid;
	bdev->required_alignment = lvs_bdev->bdev->required_alignment;
	bdev->split_on_optimal_io_boundary = true;
	bdev->optimal_io_boundary = spdk_bs_get_cluster_size(lvol->lvol_store->blobstore) / bdev->blocklen;

	bdev->ctxt = lvol;
	bdev->fn_table = &vbdev_lvol_fn_table;
	bdev->module = &g_lvol_if;

	/* Set default bdev reset waiting time. This value indicates how much
	 * time a reset should wait before forcing a reset down to the underlying
	 * bdev module.
	 * Setting this parameter is mainly to avoid "empty" resets to a shared
	 * bdev that may be used by multiple lvols. */
	bdev->reset_io_drain_timeout = SPDK_BDEV_RESET_IO_DRAIN_RECOMMENDED_VALUE;

	rc = spdk_bdev_register(bdev);
	if (rc) {
		free(lvol_bdev);
		return rc;
	}
	lvol->bdev = bdev;
	/* Before any NVMe-oF namespace on this bdev loads its reservation state */
	vbdev_lvol_resv_refresh(lvol);

	alias = spdk_sprintf_alloc("%s/%s", lvs_bdev->lvs->name, lvol->name);
	if (alias == NULL) {
		SPDK_ERRLOG("Cannot alloc memory for alias\n");
		spdk_bdev_unregister(lvol->bdev, (destroy ? _create_lvol_disk_destroy_cb :
						  _create_lvol_disk_unload_cb), lvol);
		return -ENOMEM;
	}

	rc = spdk_bdev_alias_add(bdev, alias);
	if (rc != 0) {
		SPDK_ERRLOG("Cannot add alias to lvol bdev\n");
		spdk_bdev_unregister(lvol->bdev, (destroy ? _create_lvol_disk_destroy_cb :
						  _create_lvol_disk_unload_cb), lvol);
	}
	free(alias);

	return rc;
}

static void
_vbdev_lvol_create_cb(void *cb_arg, struct spdk_lvol *lvol, int lvolerrno)
{
	struct spdk_lvol_with_handle_req *req = cb_arg;

	/* Failure contract: lvol == NULL with a negative errno. Harden against
	 * a positive errno slipping through (a single sign slip here crashed
	 * the node on a leadership demotion): any nonzero errno or NULL lvol
	 * is a failure, and the errno is normalized to negative so downstream
	 * `< 0` checks keep working. */
	if (lvolerrno != 0 || lvol == NULL) {
		if (lvolerrno > 0) {
			lvolerrno = -lvolerrno;
		} else if (lvolerrno == 0) {
			lvolerrno = -EINVAL;
		}
		goto end;
	}

	lvol->priority_class = req->lvol_priority_class;
	vbdev_lvol_set_io_priority_class(lvol);

	lvolerrno = _create_lvol_disk(lvol, true);

end:
	req->cb_fn(req->cb_arg, lvol, lvolerrno);
	free(req);
}

static void
spdk_bsdump_done(void *arg, int bserrno)
{
	struct spdk_lvol_with_handle_req *req = arg;	
	if (bserrno != 0) {
		SPDK_ERRLOG("lvs dump failed.\n");
	}
	SPDK_INFOLOG(vbdev_lvol, "lvs dumping done successfully.\n");
	fclose(req->fp);
	req->cb_fn(req->cb_arg, NULL, bserrno);
	free(req);
}


int
vbdev_lvs_dump(struct spdk_lvol_store *lvs, const char *file, spdk_lvol_op_with_handle_complete cb_fn,
		  void *cb_arg)
{
	struct spdk_lvol_with_handle_req *req;
	FILE *fp = NULL;

	fp = fopen(file, "w");  // Open the file in write mode

	if (fp == NULL) {
		SPDK_ERRLOG("Error opening file for writing\n");
		return -1;
	}

	req = calloc(1, sizeof(*req));
	if (req == NULL) {
		return -ENOMEM;
	}	
	req->cb_fn = cb_fn;
	req->cb_arg = cb_arg;
	req->fp = fp;

	if (lvs == NULL) {
		SPDK_ERRLOG("lvol store does not exist\n");
		return -EINVAL;
	}
	
	spdk_bs_dumpv2(lvs->blobstore, fp, spdk_bsdump_done, req);
	return 0;
}

int
vbdev_lvol_create(struct spdk_lvol_store *lvs, const char *name, uint64_t sz,
		  bool thin_provision, enum lvol_clear_method clear_method, int8_t lvol_priority_class,
		  uint8_t geometry, spdk_lvol_op_with_handle_complete cb_fn,
		  void *cb_arg)
{
	struct spdk_lvol_with_handle_req *req;
	int rc;

	req = calloc(1, sizeof(*req));
	if (req == NULL) {
		return -ENOMEM;
	}
	req->lvol_priority_class = lvol_priority_class;
	req->cb_fn = cb_fn;
	req->cb_arg = cb_arg;

	rc = spdk_lvol_create(lvs, name, sz, thin_provision, clear_method, geometry,
			      _vbdev_lvol_create_cb, req);
	if (rc != 0) {
		free(req);
	}

	return rc;
}

int
vbdev_lvol_create_hublvol(struct spdk_lvol_store *lvs, const char *name, spdk_lvol_op_with_handle_complete cb_fn, void *cb_arg)
{
	struct spdk_lvol_with_handle_req *req;
	int rc;

	req = calloc(1, sizeof(*req));
	if (req == NULL) {
		return -ENOMEM;
	}
	req->lvol_priority_class = 0;
	req->cb_fn = cb_fn;
	req->cb_arg = cb_arg;

	rc = spdk_lvol_create_hublvol(lvs, name, _vbdev_lvol_create_cb, req);
	if (rc != 0) {
		free(req);
	}

	return rc;
}

void
vbdev_lvol_delete_hublvol(struct spdk_lvol *lvol, spdk_lvol_op_complete cb_fn, void *cb_arg)
{
	struct lvol_store_bdev *lvs_bdev;	

	if (lvol->action_in_progress == true) {
		cb_fn(cb_arg, -EPERM);
		return;
	}

	/*
	 * During destruction of an lvolstore, _vbdev_lvs_unload() iterates through lvols until they
	 * are all deleted. There may be some IO required
	 */

	lvs_bdev = vbdev_get_lvs_bdev_by_lvs(lvol->lvol_store);
	if (lvs_bdev == NULL) {
		SPDK_DEBUGLOG(vbdev_lvol, "lvol %s: lvolstore is being removed\n",
			      lvol->unique_id);
		cb_fn(cb_arg, -ENODEV);
		return;
	}

	_vbdev_lvol_destroy(lvol, cb_fn, cb_arg, true);
}

int
vbdev_lvol_register(struct spdk_lvol_store *lvs, const char *name, const char *registered_uuid, uint64_t blobid,
		  bool thin_provision, enum lvol_clear_method clear_method, int8_t lvol_priority_class,
		  spdk_lvol_op_with_handle_complete cb_fn,
		  void *cb_arg)
{
	struct spdk_lvol_with_handle_req *req;
	int rc;

	req = calloc(1, sizeof(*req));
	if (req == NULL) {
		return -ENOMEM;
	}
	req->lvol_priority_class = lvol_priority_class;
	req->cb_fn = cb_fn;
	req->cb_arg = cb_arg;

	rc = spdk_lvol_register_live(lvs, name, registered_uuid, blobid, thin_provision, clear_method,
			      _vbdev_lvol_create_cb, req);
	if (rc != 0) {
		free(req);
	}

	return rc;
}

void
vbdev_lvol_create_snapshot(struct spdk_lvol *lvol, const char *snapshot_name,
			   spdk_lvol_op_with_handle_complete cb_fn, void *cb_arg)
{
	struct spdk_lvol_with_handle_req *req;

	req = calloc(1, sizeof(*req));
	if (req == NULL) {
		cb_fn(cb_arg, NULL, -ENOMEM);
		return;
	}

	req->cb_fn = cb_fn;
	req->cb_arg = cb_arg;

	spdk_lvol_create_snapshot(lvol, snapshot_name, _vbdev_lvol_create_cb, req);
}


/* --- consistency-group snapshots ------------------------------------------
 *
 * Sequence: group-freeze member 0..n-1  ->  snapshot every member (submitted
 *           in parallel, 95ac0d3b5)  ->  group-unfreeze member 0..n-1  ->  complete.
 *
 * The group freeze is a pure refcount (spdk_blob_group_freeze_io): each
 * per-member vbdev_lvol_create_snapshot still takes its own
 * spdk_snapshot_freeze_blob internally, which only moves the refcount
 * between 1 and 2 inside the group window, so host IO on every member is
 * parked from before the first snapshot until after the last -- that is
 * what makes the set crash-consistent as a GROUP.
 *
 * Failure rules (per the feature spec): a freeze failure unwinds the
 * freezes taken so far and fails without having created anything. A
 * snapshot failure FIRST unfreezes every frozen member -- host IO must
 * never stay parked because a snapshot failed -- and THEN garbage-collects
 * the snapshots already taken, newest first.
 */
/*
 * Members are re-looked up before every use (group_snap_lookup): a member can be
 * deleted or closed while the group waits for a freeze, a snapshot or an unfreeze, and
 * the caller's lvol pointer is then dangling. A member that is gone fails the group
 * before its snapshot (-ENODEV); after it, its freeze went with its blob handle and the
 * unfreeze skips it.
 *
 * A member snapshot that is still running GROUP_SNAP_TIMEOUT_US after the snapshots
 * were submitted no longer holds the other members: every member is group-unfrozen, the
 * caller gets -ETIMEDOUT, and the snapshots that complete later are garbage-collected
 * (they were not taken inside one frozen window). The stuck member itself stays frozen
 * by its own snapshot's freeze until that snapshot completes; only the group's hold is
 * released. The freeze and unfreeze phases have no timeout: they are local
 * for_each_channel passes that only stall when an SPDK thread is wedged, and nothing
 * here could recover that.
 */
#define GROUP_SNAP_TIMEOUT_US		(10ULL * 1000 * 1000)
/* A group unfreeze fails only on -ENOMEM, with the freeze still held: retry it. */
#define GROUP_SNAP_UNFREEZE_RETRY_US	1000
#define GROUP_SNAP_UNFREEZE_RETRIES	1000

enum group_snap_phase {
	GRP_SNAP_FREEZE = 0,
	GRP_SNAP_CREATE,
	GRP_SNAP_INPROCESS,
	GRP_SNAP_UNFREEZE,
	GRP_SNAP_DRAIN,		/* timed out and answered: waiting for late snapshot completions */
	GRP_SNAP_GC,
	GRP_SNAP_GC_INPROCESS
};

struct spdk_lvol_group_snap_entry;

struct vbdev_lvol_group_snap_ctx {
	struct spdk_lvol_group_snap_entry *entry;
	struct vbdev_lvol_group_snap_entry	*entries;	/* the caller's; NULL once answered */
	uint32_t		count;
	uint32_t		completed;	/* async completions plus submission reference */
	uint32_t		idx;		/* cursor of the freeze / unfreeze phases; GC: destroys submitted */
	enum group_snap_phase			phase;
	int				rc;		/* first error, sticky */
	struct spdk_lvol_store	*lvs;		/* compared, never dereferenced unless still registered */
	bool			submitted;	/* member snapshots were submitted */
	bool			answered;	/* cb_fn was called */
	uint32_t		unfreeze_retries;
	struct spdk_poller	*timeout_poller;
	struct spdk_poller	*retry_poller;
	vbdev_lvol_group_snapshot_complete	cb_fn;
	void			*cb_arg;
};

struct spdk_lvol_group_snap_entry {
	struct vbdev_lvol_group_snap_ctx	*ctx;
	uint32_t	idx;
	/* Only dereferenced after group_snap_lookup() found them still in the lvstore. */
	struct spdk_lvol	*lvol;
	struct spdk_uuid	lvol_uuid;
	struct spdk_blob	*frozen_blob;	/* blob this group froze; NULL = not frozen */
	struct spdk_lvol	*snap;		/* created snapshot */
	struct spdk_uuid	snap_uuid;
};

static void group_snap_advance(struct vbdev_lvol_group_snap_ctx *ctx);

/*
 * Return lvol if it is still a live lvol of the group's lvstore, else NULL. The cached
 * pointer is only compared until it is found in the lvstore's list; the uuid check
 * guards against a new lvol allocated at a freed one's address.
 */
static struct spdk_lvol *
group_snap_lookup(struct vbdev_lvol_group_snap_ctx *ctx, struct spdk_lvol *cached,
		  const struct spdk_uuid *uuid)
{
	struct lvol_store_bdev *lvs_bdev;
	struct spdk_lvol *lvol;

	if (cached == NULL) {
		return NULL;
	}
	for (lvs_bdev = vbdev_lvol_store_first(); lvs_bdev != NULL;
	     lvs_bdev = vbdev_lvol_store_next(lvs_bdev)) {
		if (lvs_bdev->lvs != ctx->lvs) {
			continue;
		}
		TAILQ_FOREACH(lvol, &ctx->lvs->lvols, link) {
			if (lvol == cached && spdk_uuid_compare(&lvol->uuid, uuid) == 0) {
				return lvol;
			}
		}
		return NULL;
	}
	return NULL;
}

/* report_snaps: false when answering early (timeout): every snapshot is still to be GC'd. */
static void
group_snap_answer(struct vbdev_lvol_group_snap_ctx *ctx, bool report_snaps)
{
	uint32_t i;

	if (ctx->answered) {
		return;
	}
	for (i = 0; i < ctx->count; i++) {
		ctx->entries[i].snap = report_snaps ? ctx->entry[i].snap : NULL;
	}
	ctx->answered = true;
	ctx->cb_fn(ctx->cb_arg, ctx->entries, ctx->count, ctx->rc);
	/* The caller may free its entries now. */
	ctx->entries = NULL;
}

static void
group_snap_complete(struct vbdev_lvol_group_snap_ctx *ctx)
{
	spdk_poller_unregister(&ctx->timeout_poller);
	spdk_poller_unregister(&ctx->retry_poller);
	group_snap_answer(ctx, true);
	free(ctx->entry);
	free(ctx);
}

static void
group_snap_freeze_cb(void *cb_arg, int lvolerrno)
{
	struct vbdev_lvol_group_snap_ctx *ctx = cb_arg;

	if (lvolerrno != 0) {
		SPDK_ERRLOG("group snapshot: freeze of member %u failed: %d\n",
			    ctx->idx, lvolerrno);
		/* A failed group freeze moves no counter: this member holds nothing. */
		ctx->entry[ctx->idx].frozen_blob = NULL;
		ctx->rc = lvolerrno;
		/* Nothing created yet; unwind the freezes taken so far. */
		ctx->phase = GRP_SNAP_UNFREEZE;
		ctx->idx = 0;
		group_snap_advance(ctx);
		return;
	}
	ctx->idx++;
	group_snap_advance(ctx);
}

static void
group_snap_create_cb(void *cb_arg, struct spdk_lvol *snap, int lvolerrno)
{
	struct spdk_lvol_group_snap_entry *e = cb_arg;
	struct vbdev_lvol_group_snap_ctx *ctx = e->ctx;

	ctx->completed++;
	if (lvolerrno != 0 || snap == NULL) {
		SPDK_ERRLOG("group snapshot: snapshot of member %u failed: %d\n",
			    e->idx, lvolerrno);
		if (ctx->rc == 0) {
			ctx->rc = lvolerrno != 0 ? lvolerrno : -EIO;
		}
	} else {
		e->snap = snap;
		e->snap_uuid = snap->uuid;
	}
	/* After a timeout the unfreeze runs first; it looks at completed when it is done. */
	if (ctx->phase == GRP_SNAP_INPROCESS || ctx->phase == GRP_SNAP_DRAIN) {
		group_snap_advance(ctx);
	}
}

static int
group_snap_unfreeze_retry(void *cb_arg)
{
	struct vbdev_lvol_group_snap_ctx *ctx = cb_arg;

	spdk_poller_unregister(&ctx->retry_poller);
	group_snap_advance(ctx);
	return SPDK_POLLER_BUSY;
}

static void
group_snap_unfreeze_cb(void *cb_arg, int lvolerrno)
{
	struct vbdev_lvol_group_snap_ctx *ctx = cb_arg;

	if (lvolerrno != 0) {
		/*
		 * The group unfreeze fails only before it drops the counts (-ENOMEM): the member
		 * is still frozen. Moving on would leave its host IO parked for good, so retry
		 * the same member a bounded number of times.
		 */
		if (ctx->unfreeze_retries < GROUP_SNAP_UNFREEZE_RETRIES) {
			ctx->unfreeze_retries++;
			ctx->retry_poller = spdk_poller_register(group_snap_unfreeze_retry, ctx,
					    GROUP_SNAP_UNFREEZE_RETRY_US);
			if (ctx->retry_poller != NULL) {
				return;
			}
		}
		/* Keep going: the remaining members must still be unfrozen. */
		SPDK_ERRLOG("group snapshot: unfreeze of member %u failed: %d, giving up after %u "
			    "retries (member stays frozen)\n", ctx->idx, lvolerrno, ctx->unfreeze_retries);
		if (ctx->rc == 0) {
			ctx->rc = lvolerrno;
		}
	}
	ctx->entry[ctx->idx].frozen_blob = NULL;
	ctx->unfreeze_retries = 0;
	ctx->idx++;
	group_snap_advance(ctx);
}

static int
group_snap_timeout(void *cb_arg)
{
	struct vbdev_lvol_group_snap_ctx *ctx = cb_arg;

	spdk_poller_unregister(&ctx->timeout_poller);
	if (ctx->phase != GRP_SNAP_INPROCESS) {
		return SPDK_POLLER_BUSY;
	}
	SPDK_ERRLOG("group snapshot: %u of %u member snapshots still running after %" PRIu64
		    " us; unfreezing the group and failing it\n",
		    ctx->count + 1 - ctx->completed, ctx->count, (uint64_t)GROUP_SNAP_TIMEOUT_US);
	if (ctx->rc == 0) {
		ctx->rc = -ETIMEDOUT;
	}
	ctx->phase = GRP_SNAP_UNFREEZE;
	ctx->idx = 0;
	group_snap_advance(ctx);
	return SPDK_POLLER_BUSY;
}

static void
group_snap_gc_cb(void *cb_arg, int lvolerrno)
{
	struct spdk_lvol_group_snap_entry *e = cb_arg;
	struct vbdev_lvol_group_snap_ctx *ctx = e->ctx;

	ctx->completed++;
	if (lvolerrno != 0) {
		SPDK_ERRLOG("group snapshot: GC of partial snapshot %u failed: %d "
			    "(snapshot left behind)\n", e->idx, lvolerrno);
	} else {
		e->snap = NULL;
	}
	group_snap_advance(ctx);
}

static void
group_snap_advance(struct vbdev_lvol_group_snap_ctx *ctx)
{
	struct spdk_lvol_group_snap_entry *e;
	struct spdk_lvol *lvol;
	uint32_t i = 0;

	switch (ctx->phase) {

	case GRP_SNAP_FREEZE:
		/* Park IO on EVERY member before the first snapshot is taken. */
		if (ctx->idx < ctx->count) {
			e = &ctx->entry[ctx->idx];
			lvol = group_snap_lookup(ctx, e->lvol, &e->lvol_uuid);
			if (lvol == NULL || lvol->blob == NULL) {
				SPDK_ERRLOG("group snapshot: member %u was deleted or closed before "
					    "it was frozen\n", ctx->idx);
				ctx->rc = -ENODEV;
				ctx->phase = GRP_SNAP_UNFREEZE;
				ctx->idx = 0;
				group_snap_advance(ctx);
				return;
			}
			e->frozen_blob = lvol->blob;
			spdk_blob_group_freeze_io(lvol->blob, group_snap_freeze_cb, ctx);
			return;
		}
		ctx->phase = GRP_SNAP_CREATE;
		ctx->idx = 0;
		group_snap_advance(ctx);
		return;
	case GRP_SNAP_CREATE:
		ctx->phase = GRP_SNAP_INPROCESS;
		ctx->submitted = true;
		ctx->timeout_poller = spdk_poller_register(group_snap_timeout, ctx,
				      GROUP_SNAP_TIMEOUT_US);
		if (ctx->timeout_poller == NULL) {
			SPDK_WARNLOG("group snapshot: cannot arm the %" PRIu64 " us timeout\n",
				     (uint64_t)GROUP_SNAP_TIMEOUT_US);
		}

		/* All members are frozen: the snapshots are taken in parallel (95ac0d3b5). */
		for (i = 0; i < ctx->count; i++) {
			e = &ctx->entry[i];
			lvol = group_snap_lookup(ctx, e->lvol, &e->lvol_uuid);
			if (lvol == NULL) {
				SPDK_ERRLOG("group snapshot: member %u was deleted or closed while "
					    "frozen\n", i);
				ctx->completed++;
				if (ctx->rc == 0) {
					ctx->rc = -ENODEV;
				}
				continue;
			}
			vbdev_lvol_create_snapshot(lvol, ctx->entries[i].snapshot_name,
						   group_snap_create_cb, e);
		}
		/*
		* Account for the submission loop with one extra completion. A snapshot
		* callback may run inline and call group_snap_advance(), but it must not
		* complete/free ctx while this loop is still submitting requests.
		*
		* Each snapshot callback increments completed once. After all requests
		* have been submitted, increment completed once more for the submission
		* loop itself. Therefore this phase completes only when
		* completed == count + 1.
		*/
		ctx->completed++;
		group_snap_advance(ctx);
		return;
	case GRP_SNAP_INPROCESS:
		if (ctx->completed != ctx->count + 1) {
			SPDK_NOTICELOG("GRP_SNAP_INPROCESS: completed=%d, count=%d\n", ctx->completed, ctx->count);
			return;
		}
		spdk_poller_unregister(&ctx->timeout_poller);

		if (ctx->rc != 0) {
			SPDK_ERRLOG("group snapshot creation failed: rc=%d\n", ctx->rc);
		}
		/* Unfreeze FIRST (host IO is never held hostage to cleanup), then GC. */
		ctx->phase = GRP_SNAP_UNFREEZE;
		ctx->idx = 0;
		group_snap_advance(ctx);
		return;
	case GRP_SNAP_UNFREEZE:
		/* Unfreeze exactly the members that were frozen. */
		while (ctx->idx < ctx->count && ctx->entry[ctx->idx].frozen_blob == NULL) {
			ctx->idx++;
		}
		if (ctx->idx < ctx->count) {
			e = &ctx->entry[ctx->idx];
			lvol = group_snap_lookup(ctx, e->lvol, &e->lvol_uuid);
			if (lvol == NULL || lvol->blob != e->frozen_blob) {
				/* Its blob handle was closed with it, and the freeze with the handle. */
				SPDK_WARNLOG("group snapshot: member %u was deleted or closed while "
					     "frozen; nothing left to unfreeze\n", ctx->idx);
				e->frozen_blob = NULL;
				ctx->idx++;
				group_snap_advance(ctx);
				return;
			}
			spdk_blob_group_unfreeze_io(e->frozen_blob, group_snap_unfreeze_cb, ctx);
			return;
		}
		if (ctx->submitted && ctx->completed != ctx->count + 1) {
			/* Timed out: the members are released, answer now, GC what comes late. */
			group_snap_answer(ctx, false);
			ctx->phase = GRP_SNAP_DRAIN;
			return;
		}
		if (ctx->rc != 0) {
			ctx->phase = GRP_SNAP_GC;
			group_snap_advance(ctx);
			return;
		}
		group_snap_complete(ctx);
		return;
	case GRP_SNAP_DRAIN:
		if (ctx->completed != ctx->count + 1) {
			return;
		}
		ctx->phase = GRP_SNAP_GC;
		group_snap_advance(ctx);
		return;
	case GRP_SNAP_GC:
		ctx->completed = 0;
		ctx->idx = 0;
		ctx->phase = GRP_SNAP_GC_INPROCESS;
		for (i = 0; i < ctx->count; i++) {
			e = &ctx->entry[i];
			if (e->snap == NULL) {
				continue;
			}
			lvol = group_snap_lookup(ctx, e->snap, &e->snap_uuid);
			if (lvol == NULL) {
				SPDK_WARNLOG("group snapshot: partial snapshot %u is already gone\n", i);
				e->snap = NULL;
				continue;
			}
			ctx->idx++;
			vbdev_lvol_destroy(lvol, group_snap_gc_cb, e, true);
		}

		/*
		* Account for the GC submission loop with one extra completion. A destroy
		* callback may run inline and call group_snap_advance(), but it must not
		* complete/free ctx while this loop is still submitting requests.
		*
		* idx is the number of destroy requests submitted. Each destroy callback
		* increments completed once, and the increment below accounts for the
		* submission loop itself. Therefore GC completes only when
		* completed == idx + 1.
		*/
		ctx->completed++;
		group_snap_advance(ctx);
		return;
	case GRP_SNAP_GC_INPROCESS:
		if (ctx->completed != ctx->idx + 1) {
			SPDK_ERRLOG("GRP_SNAP_GC_INPROCESS: idx=%d, completed=%d\n", ctx->idx, ctx->completed);
			return;
		}
		group_snap_complete(ctx);
		return;
	default:
		assert(false);
	}
}

void
vbdev_lvol_create_snapshot_group(struct vbdev_lvol_group_snap_entry *entries,
				 uint32_t count,
				 vbdev_lvol_group_snapshot_complete cb_fn, void *cb_arg)
{
	struct vbdev_lvol_group_snap_ctx *ctx;
	struct spdk_lvol_store *lvs = NULL;
	uint32_t i;

	if (count == 0 || entries == NULL) {
		cb_fn(cb_arg, entries, count, -EINVAL);
		return;
	}

	/* All members must share one LVS */
	for (i = 0; i < count; i++) {
		if (entries[i].lvol == NULL || entries[i].lvol->lvol_store == NULL) {
			SPDK_ERRLOG("group snapshot: member %u missing or not in lvs %s\n",
				    i, lvs ? lvs->name : "?");
			cb_fn(cb_arg, entries, count, -EINVAL);
			return;
		}

		if (lvs == NULL) {
			lvs = entries[i].lvol->lvol_store;
		} else if (entries[i].lvol->lvol_store != lvs) {
			SPDK_ERRLOG("group snapshot: member %u not in same lvs %s\n",
				    i, lvs->name);
			cb_fn(cb_arg, entries, count, -EINVAL);
			return;
		}

		entries[i].snap = NULL;
	}

	ctx = calloc(1, sizeof(*ctx));
	if (ctx == NULL) {
		SPDK_NOTICELOG("Snapshotting blob failed\n");
		cb_fn(cb_arg, entries, count, -ENOMEM);
		return;
	}
	ctx->entry = calloc(count, sizeof(*ctx->entry));
	if (ctx->entry == NULL) {
		SPDK_NOTICELOG("Snapshotting blob failed\n");
		free(ctx);
		cb_fn(cb_arg, entries, count, -ENOMEM);
		return;
	}
	for (i = 0; i < count; i++) {
		ctx->entry[i].ctx = ctx;
		ctx->entry[i].idx = i;
		ctx->entry[i].lvol = entries[i].lvol;
		ctx->entry[i].lvol_uuid = entries[i].lvol->uuid;
	}
	ctx->entries = entries;
	ctx->count = count;
	ctx->lvs = lvs;
	ctx->cb_fn = cb_fn;
	ctx->cb_arg = cb_arg;
	ctx->phase = GRP_SNAP_FREEZE;
	group_snap_advance(ctx);
}


static void
vbdev_lvol_update_snapshot_clone_cb(void *cb_arg, struct spdk_lvol *lvol, int lvolerrno)
{
	struct spdk_lvol_with_handle_req *req = cb_arg;
	req->cb_fn(req->cb_arg, lvol, lvolerrno);
	free(req);
}

void
vbdev_lvol_update_snapshot_clone(struct spdk_lvol *lvol, struct spdk_lvol *origlvol,
			   bool clone, spdk_lvol_op_with_handle_complete cb_fn, void *cb_arg)
{
	struct spdk_lvol_with_handle_req *req;

	req = calloc(1, sizeof(*req));
	if (req == NULL) {
		cb_fn(cb_arg, NULL, -ENOMEM);
		return;
	}

	req->cb_fn = cb_fn;
	req->cb_arg = cb_arg;
	if (clone) {
		spdk_lvol_update_clone(lvol, vbdev_lvol_update_snapshot_clone_cb, req);
		return;
	}
	spdk_lvol_update_snapshot_clone(lvol, origlvol, vbdev_lvol_update_snapshot_clone_cb, req);
}

void
vbdev_lvol_create_clone(struct spdk_lvol *lvol, const char *clone_name,
			spdk_lvol_op_with_handle_complete cb_fn, void *cb_arg)
{
	struct spdk_lvol_with_handle_req *req;

	req = calloc(1, sizeof(*req));
	if (req == NULL) {
		cb_fn(cb_arg, NULL, -ENOMEM);
		return;
	}

	req->cb_fn = cb_fn;
	req->cb_arg = cb_arg;

	spdk_lvol_create_clone(lvol, clone_name, _vbdev_lvol_create_cb, req);
}

static void
ignore_bdev_event_cb(enum spdk_bdev_event_type type, struct spdk_bdev *bdev, void *ctx)
{
}

void
vbdev_lvol_create_bdev_clone(const char *esnap_name,
			     struct spdk_lvol_store *lvs, const char *clone_name,
			     spdk_lvol_op_with_handle_complete cb_fn, void *cb_arg)
{
	struct spdk_lvol_with_handle_req *req;
	struct spdk_bdev_desc *desc;
	struct spdk_bdev *bdev;
	char bdev_uuid[SPDK_UUID_STRING_LEN];
	uint64_t sz;
	int rc;

	if (lvs == NULL) {
		SPDK_ERRLOG("lvol store not specified\n");
		cb_fn(cb_arg, NULL, -EINVAL);
		return;
	}

	rc = spdk_bdev_open_ext(esnap_name, false, ignore_bdev_event_cb, NULL, &desc);
	if (rc != 0) {
		SPDK_ERRLOG("bdev '%s' could not be opened: error %d\n", esnap_name, rc);
		cb_fn(cb_arg, NULL, rc);
		return;
	}
	bdev = spdk_bdev_desc_get_bdev(desc);

	rc = spdk_uuid_fmt_lower(bdev_uuid, sizeof(bdev_uuid), spdk_bdev_get_uuid(bdev));
	if (rc != 0) {
		spdk_bdev_close(desc);
		SPDK_ERRLOG("bdev %s: unable to parse UUID\n", esnap_name);
		assert(false);
		cb_fn(cb_arg, NULL, -ENODEV);
		return;
	}

	req = calloc(1, sizeof(*req));
	if (req == NULL) {
		spdk_bdev_close(desc);
		cb_fn(cb_arg, NULL, -ENOMEM);
		return;
	}

	req->cb_fn = cb_fn;
	req->cb_arg = cb_arg;

	sz = spdk_bdev_get_num_blocks(bdev) * spdk_bdev_get_block_size(bdev);
	rc = spdk_lvol_create_esnap_clone(bdev_uuid, sizeof(bdev_uuid), sz, lvs, clone_name,
					  _vbdev_lvol_create_cb, req);
	spdk_bdev_close(desc);
	if (rc != 0) {
		cb_fn(cb_arg, NULL, rc);
		free(req);
	}
}

static void
_vbdev_lvol_rename_cb(void *cb_arg, int lvolerrno)
{
	struct spdk_lvol_req *req = cb_arg;

	if (lvolerrno != 0) {
		SPDK_ERRLOG("Renaming lvol failed\n");
	}

	req->cb_fn(req->cb_arg, lvolerrno);
	free(req);
}

void
vbdev_lvol_rename(struct spdk_lvol *lvol, const char *new_lvol_name,
		  spdk_lvol_op_complete cb_fn, void *cb_arg)
{
	struct spdk_lvol_req *req;
	int rc;

	rc = _vbdev_lvol_change_bdev_alias(lvol, new_lvol_name);
	if (rc != 0) {
		SPDK_ERRLOG("renaming lvol to '%s' does not succeed\n", new_lvol_name);
		cb_fn(cb_arg, rc);
		return;
	}

	req = calloc(1, sizeof(*req));
	if (req == NULL) {
		cb_fn(cb_arg, -ENOMEM);
		return;
	}
	req->cb_fn = cb_fn;
	req->cb_arg = cb_arg;

	spdk_lvol_rename(lvol, new_lvol_name, _vbdev_lvol_rename_cb, req);
}

static void
_vbdev_lvol_resize_cb(void *cb_arg, int lvolerrno)
{
	struct spdk_lvol_req *req = cb_arg;
	struct spdk_lvol *lvol = req->lvol;
	uint64_t total_size;

	/* change bdev size */
	if (lvolerrno != 0) {
		SPDK_ERRLOG("CB function for bdev lvol %s receive error no: %d.\n", lvol->name, lvolerrno);
		goto finish;
	}

	total_size = spdk_blob_get_num_clusters(lvol->blob) *
		     spdk_bs_get_cluster_size(lvol->lvol_store->blobstore);
	assert((total_size % lvol->bdev->blocklen) == 0);
	SPDK_NOTICELOG("CB function for bdev lvol %s receive done.\n", lvol->name);
	lvolerrno = spdk_bdev_notify_blockcnt_change(lvol->bdev, total_size / lvol->bdev->blocklen);
	if (lvolerrno != 0) {
		SPDK_ERRLOG("Could not change num blocks for bdev lvol %s with error no: %d.\n",
			    lvol->name, lvolerrno);
	}

finish:
	req->cb_fn(req->cb_arg, lvolerrno);
	free(req);
}

void
vbdev_lvol_resize(struct spdk_lvol *lvol, uint64_t sz, spdk_lvol_op_complete cb_fn, void *cb_arg)
{
	struct spdk_lvol_req *req;

	if (lvol == NULL) {
		SPDK_ERRLOG("lvol does not exist\n");
		cb_fn(cb_arg, -EINVAL);
		return;
	}

	assert(lvol->bdev != NULL);

	req = calloc(1, sizeof(*req));
	if (req == NULL) {
		cb_fn(cb_arg, -ENOMEM);
		return;
	}

	req->cb_fn = cb_fn;
	req->cb_arg = cb_arg;
	req->sz = sz;
	req->lvol = lvol;
	req->rc = 0;
	spdk_lvol_resize(req->lvol, req->sz, _vbdev_lvol_resize_cb, req);
}

void
vbdev_lvol_resize_register(struct spdk_lvol *lvol, uint64_t sz, spdk_lvol_op_complete cb_fn, void *cb_arg)
{
	struct spdk_lvol_req *req;

	if (lvol == NULL) {
		SPDK_ERRLOG("lvol does not exist\n");
		cb_fn(cb_arg, -EINVAL);
		return;
	}

	assert(lvol->bdev != NULL);

	req = calloc(1, sizeof(*req));
	if (req == NULL) {
		cb_fn(cb_arg, -ENOMEM);
		return;
	}

	req->cb_fn = cb_fn;
	req->cb_arg = cb_arg;
	req->sz = sz;
	req->lvol = lvol;

	spdk_lvol_resize_register(req->lvol, req->sz, _vbdev_lvol_resize_cb, req);
}

static void
_vbdev_lvol_set_read_only_cb(void *cb_arg, int lvolerrno)
{
	struct spdk_lvol_req *req = cb_arg;
	struct spdk_lvol *lvol = req->lvol;

	if (lvolerrno != 0) {
		SPDK_ERRLOG("Could not set bdev lvol %s as read only due to error: %d.\n", lvol->name, lvolerrno);
	}

	req->cb_fn(req->cb_arg, lvolerrno);
	free(req);
}

void
vbdev_lvol_set_read_only(struct spdk_lvol *lvol, spdk_lvol_op_complete cb_fn, void *cb_arg)
{
	struct spdk_lvol_req *req;

	if (lvol == NULL) {
		SPDK_ERRLOG("lvol does not exist\n");
		cb_fn(cb_arg, -EINVAL);
		return;
	}

	assert(lvol->bdev != NULL);

	req = calloc(1, sizeof(*req));
	if (req == NULL) {
		cb_fn(cb_arg, -ENOMEM);
		return;
	}

	req->cb_fn = cb_fn;
	req->cb_arg = cb_arg;
	req->lvol = lvol;

	spdk_lvol_set_read_only(lvol, _vbdev_lvol_set_read_only_cb, req);
}

/*
 * NVMe-oF reservation state in the lvol's blob metadata.
 *
 * The leader writes it as an xattr and syncs the metadata; every node reads it on
 * the lvolstore's thread when the lvol bdev is created and whenever the metadata
 * may have changed under it (lib/lvol's refresh notification), and keeps a copy
 * that vbdev_lvol_resv_get() hands out from any thread.
 */
#define VBDEV_LVOL_RESV_XATTR	"nvmf_resv"

static pthread_mutex_t g_resv_mutex = PTHREAD_MUTEX_INITIALIZER;
static vbdev_lvol_resv_changed_cb g_resv_changed_cb;
static void *g_resv_changed_ctx;
static vbdev_lvol_resv_exec_cb g_resv_exec_cb;
static void *g_resv_exec_ctx;
static struct spdk_poller *g_resv_sync_poller;

/* The generation of an encoded state (lib/nvmf's compact encoding), if buf is one */
static bool
vbdev_lvol_resv_generation(const void *buf, size_t len, uint64_t *generation)
{
	if (buf == NULL || len < 32 || memcmp(buf, "SBRV", 4) != 0) {
		return false;
	}
	*generation = from_le64((const uint8_t *)buf + 16);
	return true;
}

/*
 * Whether buf is a state lib/nvmf can decode (spdk_nvmf_reservation_info_decode): the
 * version this target writes, at most 64 registrants of 32 bytes after the 32-byte
 * header and exactly that many, and a holder that is one of them. A state that fails
 * this is never installed: the namespace could not apply it, and a node holding it
 * would keep enforcing what it held before while reporting the state as current.
 */
#define VBDEV_LVOL_RESV_ENC_VERSION	1
#define VBDEV_LVOL_RESV_ENC_MAX_REGS	64
#define VBDEV_LVOL_RESV_ENC_NO_HOLDER	0xff

static bool
vbdev_lvol_resv_well_formed(const void *buf, size_t len)
{
	const uint8_t *p = buf;
	uint64_t generation;
	uint16_t num_regs;

	if (!vbdev_lvol_resv_generation(buf, len, &generation) ||
	    p[4] != VBDEV_LVOL_RESV_ENC_VERSION) {
		return false;
	}
	num_regs = from_le16(p + 8);
	return num_regs <= VBDEV_LVOL_RESV_ENC_MAX_REGS && len == 32 + (size_t)num_regs * 32 &&
	       (p[7] == VBDEV_LVOL_RESV_ENC_NO_HOLDER || p[7] < num_regs);
}

/* Whether new is an encoded state older than the encoded state held */
static bool
vbdev_lvol_resv_older(const void *new, size_t new_len, const void *held, size_t held_len)
{
	uint64_t ng, hg;

	return vbdev_lvol_resv_generation(new, new_len, &ng) &&
	       vbdev_lvol_resv_generation(held, held_len, &hg) && ng < hg;
}

/*
 * Read the xattr into the lvol's copy. Runs on the lvolstore's thread.
 *
 * Metadata without the xattr keeps the copy: nothing removes the xattr, so its absence
 * is never newer than what this node holds. A follower keeps the state it fetched
 * from the leader in the copy only (the blob it opened is never reparsed), and every
 * metadata reread would otherwise empty it, and the node would stop enforcing the
 * leader's reservations until the leader changed them again.
 */
static void
vbdev_lvol_resv_refresh(struct spdk_lvol *lvol)
{
	const void *value = NULL;
	size_t len = 0;
	void *copy = NULL;

	if (lvol->blob == NULL ||
	    spdk_blob_get_xattr_value(lvol->blob, VBDEV_LVOL_RESV_XATTR, &value, &len) != 0 ||
	    len == 0) {
		return;
	}
	copy = malloc(len);
	if (copy == NULL) {
		SPDK_ERRLOG("Cannot copy the reservation state of lvol %s\n", lvol->unique_id);
		return;
	}
	memcpy(copy, value, len);

	pthread_mutex_lock(&g_resv_mutex);
	if (vbdev_lvol_resv_older(copy, len, lvol->resv_cache, lvol->resv_cache_len)) {
		/* Metadata read before the leader's latest change reached this node */
		pthread_mutex_unlock(&g_resv_mutex);
		free(copy);
		return;
	}
	free(lvol->resv_cache);
	lvol->resv_cache = copy;
	lvol->resv_cache_len = len;
	pthread_mutex_unlock(&g_resv_mutex);
}

struct vbdev_lvol_resv_refresh_ctx {
	struct spdk_lvol_store	*lvs;
	spdk_blob_id		blob_id;	/* SPDK_BLOBID_INVALID for every lvol */
};

static void
vbdev_lvol_resv_refresh_lvol_and_notify(struct spdk_lvol *lvol)
{
	vbdev_lvol_resv_refresh(lvol);
	if (g_resv_changed_cb && lvol->bdev) {
		g_resv_changed_cb(lvol->bdev, g_resv_changed_ctx);
	}
}

static void
vbdev_lvol_resv_refresh_msg(void *arg)
{
	struct vbdev_lvol_resv_refresh_ctx *ctx = arg;
	struct spdk_lvol *lvol;

	TAILQ_FOREACH(lvol, &ctx->lvs->lvols, link) {
		if (ctx->blob_id == SPDK_BLOBID_INVALID || lvol->blob_id == ctx->blob_id) {
			vbdev_lvol_resv_refresh_lvol_and_notify(lvol);
		}
	}
	free(ctx);
}

/* lib/lvol: this node became a leader, or reread the metadata as a non-leader */
static void
vbdev_lvol_on_lvs_refresh(struct spdk_lvol_store *lvs, struct spdk_lvol *lvol, void *unused)
{
	struct vbdev_lvol_resv_refresh_ctx *ctx;

	ctx = calloc(1, sizeof(*ctx));
	if (ctx == NULL) {
		SPDK_ERRLOG("Cannot refresh the reservation state of lvolstore %s\n", lvs->name);
		return;
	}
	if (lvs->leader) {
		struct lvol_store_bdev *lvs_bdev = vbdev_get_lvs_bdev_by_lvs(lvs);

		/* A new leader starts a new incarnation of the epoch */
		if (lvs_bdev != NULL) {
			lvs_bdev->resv_epoch = 0;
		}
	}
	ctx->lvs = lvs;
	ctx->blob_id = lvol ? lvol->blob_id : SPDK_BLOBID_INVALID;
	if (spdk_get_thread() == lvs->thread) {
		vbdev_lvol_resv_refresh_msg(ctx);
	} else {
		spdk_thread_send_msg(lvs->thread, vbdev_lvol_resv_refresh_msg, ctx);
	}
}

bool
vbdev_lvol_is_lvol_bdev(struct spdk_bdev *bdev)
{
	return bdev != NULL && vbdev_lvol_get_from_bdev(bdev) != NULL;
}

int
vbdev_lvol_resv_get(struct spdk_bdev *bdev, void *buf, size_t *len)
{
	struct spdk_lvol *lvol = vbdev_lvol_get_from_bdev(bdev);
	int rc = 0;

	if (lvol == NULL) {
		return -ENODEV;
	}

	pthread_mutex_lock(&g_resv_mutex);
	if (lvol->resv_cache == NULL) {
		rc = -ENOENT;
	} else if (*len < lvol->resv_cache_len) {
		*len = lvol->resv_cache_len;
		rc = -ENOBUFS;
	} else {
		memcpy(buf, lvol->resv_cache, lvol->resv_cache_len);
		*len = lvol->resv_cache_len;
	}
	pthread_mutex_unlock(&g_resv_mutex);

	return rc;
}

struct vbdev_lvol_resv_put_ctx {
	struct spdk_lvol_store	*lvs;
	spdk_blob_id		blob_id;
	struct spdk_thread	*thread;
	vbdev_lvol_resv_cb	cb_fn;
	void			*cb_arg;
	int			rc;
	/* The lvol's next copy, allocated before anything is committed, so a stored
	 * state always becomes the copy the next update and every fetch read */
	void			*cache;
	/* The xattr before this store, restored if the store fails */
	void			*prev;
	size_t			prev_len;
	bool			had_prev;
	size_t			len;
	uint8_t			buf[];
};

static void
vbdev_lvol_resv_put_complete(void *arg)
{
	struct vbdev_lvol_resv_put_ctx *ctx = arg;

	ctx->cb_fn(ctx->cb_arg, ctx->rc);
	free(ctx->cache);
	free(ctx->prev);
	free(ctx);
}

static void
vbdev_lvol_resv_put_finish(struct vbdev_lvol_resv_put_ctx *ctx, int rc)
{
	ctx->rc = rc;
	spdk_thread_send_msg(ctx->thread, vbdev_lvol_resv_put_complete, ctx);
}

static struct spdk_lvol *
vbdev_lvol_resv_find(struct spdk_lvol_store *lvs, spdk_blob_id blob_id)
{
	struct spdk_lvol *lvol;

	TAILQ_FOREACH(lvol, &lvs->lvols, link) {
		if (lvol->blob_id == blob_id) {
			return lvol;
		}
	}
	return NULL;
}

/*
 * The leader's epoch: a random incarnation in the high half, so that a restarted or
 * newly elected leader does not repeat a value another node remembers, and a counter
 * in the low half that changes with every stored change. The incarnation comes from
 * the kernel: nothing seeds rand() in the target, so every process would draw the
 * same one.
 */
static uint32_t
vbdev_lvol_resv_epoch(struct lvol_store_bdev *lvs_bdev)
{
	uint32_t r;

	if (lvs_bdev->resv_epoch == 0) {
		if (getrandom(&r, sizeof(r), 0) != sizeof(r)) {
			r = (uint32_t)rand() ^ (uint32_t)spdk_get_ticks();
		}
		lvs_bdev->resv_epoch = ((r & 0x7fff) + 1) << 16;
	}
	return lvs_bdev->resv_epoch;
}

static void
vbdev_lvol_resv_epoch_bump(struct lvol_store_bdev *lvs_bdev)
{
	uint32_t epoch;

	if (lvs_bdev == NULL) {
		return;
	}
	epoch = vbdev_lvol_resv_epoch(lvs_bdev);
	lvs_bdev->resv_epoch = (epoch & 0xffff0000u) | ((epoch + 1) & 0xffffu);
}

static void
vbdev_lvol_resv_put_restored(void *arg, int rc)
{
	struct vbdev_lvol_resv_put_ctx *ctx = arg;

	if (rc != 0) {
		SPDK_ERRLOG("Restoring the reservation state of a failed store failed: %s\n",
			    spdk_strerror(-rc));
	}
	vbdev_lvol_resv_put_finish(ctx, ctx->rc);
}

/*
 * A store whose sync failed leaves its value in the blob's dirty metadata, which the
 * next sync of the blob for any reason would persist, though the namespace rolled the
 * change back. The previous value, or its absence, goes back and is synced, so the
 * metadata on disk and in memory is the state the namespace holds.
 */
static void
vbdev_lvol_resv_put_restore(struct vbdev_lvol_resv_put_ctx *ctx, struct spdk_lvol *lvol, int rc)
{
	int rrc;

	ctx->rc = rc;
	if (lvol == NULL || lvol->blob == NULL) {
		vbdev_lvol_resv_put_finish(ctx, rc);
		return;
	}
	if (ctx->had_prev) {
		rrc = spdk_blob_set_xattr(lvol->blob, VBDEV_LVOL_RESV_XATTR, ctx->prev,
					  (uint16_t)ctx->prev_len);
	} else {
		rrc = spdk_blob_remove_xattr(lvol->blob, VBDEV_LVOL_RESV_XATTR);
	}
	if (rrc != 0 && rrc != -ENOENT) {
		SPDK_ERRLOG("Cannot restore the reservation state of lvol %s: %s\n", lvol->unique_id,
			    spdk_strerror(-rrc));
		vbdev_lvol_resv_put_finish(ctx, rc);
		return;
	}
	spdk_blob_sync_md(lvol->blob, true, vbdev_lvol_resv_put_restored, ctx);
}

static void
vbdev_lvol_resv_put_synced(void *arg, int rc)
{
	struct vbdev_lvol_resv_put_ctx *ctx = arg;
	struct spdk_lvol *lvol = vbdev_lvol_resv_find(ctx->lvs, ctx->blob_id);

	if (rc != 0) {
		vbdev_lvol_resv_put_restore(ctx, lvol, rc);
		return;
	}
	if (lvol != NULL) {
		/* The stored state becomes the copy without another allocation that could
		 * fail and leave the copy a generation behind what is committed */
		pthread_mutex_lock(&g_resv_mutex);
		free(lvol->resv_cache);
		lvol->resv_cache = ctx->cache;
		lvol->resv_cache_len = ctx->len;
		ctx->cache = NULL;
		pthread_mutex_unlock(&g_resv_mutex);
		vbdev_lvol_resv_epoch_bump(vbdev_get_lvs_bdev_by_lvs(ctx->lvs));
	}
	vbdev_lvol_resv_put_finish(ctx, rc);
}

static void
vbdev_lvol_resv_put_msg(void *arg)
{
	struct vbdev_lvol_resv_put_ctx *ctx = arg;
	struct spdk_lvol *lvol = vbdev_lvol_resv_find(ctx->lvs, ctx->blob_id);
	const void *prev;
	size_t prev_len;
	int rc;

	if (lvol == NULL || lvol->blob == NULL) {
		vbdev_lvol_resv_put_finish(ctx, -ENODEV);
		return;
	}
	/* Leadership may have moved while the message was queued */
	if (!lvol->leader) {
		vbdev_lvol_resv_put_finish(ctx, -EPERM);
		return;
	}
	if (spdk_blob_get_xattr_value(lvol->blob, VBDEV_LVOL_RESV_XATTR, &prev, &prev_len) == 0) {
		ctx->prev = malloc(prev_len > 0 ? prev_len : 1);
		if (ctx->prev == NULL) {
			vbdev_lvol_resv_put_finish(ctx, -ENOMEM);
			return;
		}
		memcpy(ctx->prev, prev, prev_len);
		ctx->prev_len = prev_len;
		ctx->had_prev = true;
	}
	rc = spdk_blob_set_xattr(lvol->blob, VBDEV_LVOL_RESV_XATTR, ctx->buf, (uint16_t)ctx->len);
	if (rc != 0) {
		vbdev_lvol_resv_put_finish(ctx, rc);
		return;
	}
	spdk_blob_sync_md(lvol->blob, true, vbdev_lvol_resv_put_synced, ctx);
}

void
vbdev_lvol_resv_put(struct spdk_bdev *bdev, const void *buf, size_t len,
		    vbdev_lvol_resv_cb cb_fn, void *cb_arg)
{
	struct spdk_lvol *lvol = vbdev_lvol_get_from_bdev(bdev);
	struct vbdev_lvol_resv_put_ctx *ctx;

	if (lvol == NULL) {
		cb_fn(cb_arg, -ENODEV);
		return;
	}
	if (!lvol->leader) {
		cb_fn(cb_arg, -EPERM);
		return;
	}
	if (len > UINT16_MAX) {
		cb_fn(cb_arg, -EINVAL);
		return;
	}
	ctx = calloc(1, sizeof(*ctx) + len);
	if (ctx == NULL) {
		cb_fn(cb_arg, -ENOMEM);
		return;
	}
	ctx->cache = malloc(len > 0 ? len : 1);
	if (ctx->cache == NULL) {
		free(ctx);
		cb_fn(cb_arg, -ENOMEM);
		return;
	}
	memcpy(ctx->cache, buf, len);
	ctx->lvs = lvol->lvol_store;
	ctx->blob_id = lvol->blob_id;
	ctx->thread = spdk_get_thread();
	ctx->cb_fn = cb_fn;
	ctx->cb_arg = cb_arg;
	ctx->len = len;
	memcpy(ctx->buf, buf, len);

	spdk_thread_send_msg(lvol->lvol_store->thread, vbdev_lvol_resv_put_msg, ctx);
}

void
vbdev_lvol_set_resv_changed_cb(vbdev_lvol_resv_changed_cb cb_fn, void *ctx)
{
	g_resv_changed_cb = cb_fn;
	g_resv_changed_ctx = ctx;
}

void
vbdev_lvol_set_resv_exec_cb(vbdev_lvol_resv_exec_cb cb_fn, void *ctx)
{
	g_resv_exec_cb = cb_fn;
	g_resv_exec_ctx = ctx;
}

bool
vbdev_lvol_resv_is_leader(struct spdk_bdev *bdev)
{
	struct spdk_lvol *lvol = vbdev_lvol_get_from_bdev(bdev);

	return lvol != NULL && lvol->leader;
}

int
vbdev_lvol_resv_install(struct spdk_bdev *bdev, const void *buf, size_t len)
{
	struct spdk_lvol *lvol = vbdev_lvol_get_from_bdev(bdev);
	uint64_t generation, held;
	void *copy;

	if (lvol == NULL) {
		return -ENODEV;
	}
	if (lvol->leader) {
		return -EPERM;
	}
	if (!vbdev_lvol_resv_well_formed(buf, len) ||
	    !vbdev_lvol_resv_generation(buf, len, &generation)) {
		return -EINVAL;
	}
	copy = malloc(len);
	if (copy == NULL) {
		return -ENOMEM;
	}
	memcpy(copy, buf, len);

	pthread_mutex_lock(&g_resv_mutex);
	if (vbdev_lvol_resv_generation(lvol->resv_cache, lvol->resv_cache_len, &held) &&
	    generation <= held) {
		pthread_mutex_unlock(&g_resv_mutex);
		free(copy);
		return 0;
	}
	free(lvol->resv_cache);
	lvol->resv_cache = copy;
	lvol->resv_cache_len = len;
	pthread_mutex_unlock(&g_resv_mutex);

	if (g_resv_changed_cb && lvol->bdev) {
		g_resv_changed_cb(lvol->bdev, g_resv_changed_ctx);
	}
	return 1;
}

/* Copy between a passthrough command's data and a buffer. Only NVME_IOV_MD carries
 * its data in iovs; NVME_IO carries it in buf, and a recycled bdev_io keeps the iovs
 * and iovcnt of whatever used it before, so the type decides, not iovcnt. */
static bool
vbdev_lvol_hub_io_has_iovs(struct spdk_bdev_io *bdev_io)
{
	return bdev_io->type == SPDK_BDEV_IO_TYPE_NVME_IOV_MD;
}

static size_t
vbdev_lvol_hub_io_len(struct spdk_bdev_io *bdev_io)
{
	size_t len = 0;
	int i;

	if (vbdev_lvol_hub_io_has_iovs(bdev_io)) {
		for (i = 0; i < bdev_io->u.nvme_passthru.iovcnt; i++) {
			len += bdev_io->u.nvme_passthru.iovs[i].iov_len;
		}
		return len;
	}
	return bdev_io->u.nvme_passthru.buf ? bdev_io->u.nvme_passthru.nbytes : 0;
}

static void
vbdev_lvol_hub_io_copy(struct spdk_bdev_io *bdev_io, void *buf, size_t len, bool to_io)
{
	struct spdk_iov_xfer ix;

	if (vbdev_lvol_hub_io_has_iovs(bdev_io)) {
		spdk_iov_xfer_init(&ix, bdev_io->u.nvme_passthru.iovs, bdev_io->u.nvme_passthru.iovcnt);
		if (to_io) {
			spdk_iov_xfer_from_buf(&ix, buf, len);
		} else {
			spdk_iov_xfer_to_buf(&ix, buf, len);
		}
	} else if (to_io) {
		memcpy(bdev_io->u.nvme_passthru.buf, buf, len);
	} else {
		memcpy(buf, bdev_io->u.nvme_passthru.buf, len);
	}
}

static void
vbdev_lvol_hub_resv_complete(struct spdk_bdev_io *bdev_io, uint32_t cdw0, uint8_t sc)
{
	spdk_bdev_io_complete_nvme_status(bdev_io, cdw0, SPDK_NVME_SCT_GENERIC, sc);
}

struct vbdev_lvol_hub_resv_exec {
	struct spdk_bdev_io			*bdev_io;
	struct vbdev_lvol_resv_exec_msg		msg;
};

static void
vbdev_lvol_hub_resv_exec_done(void *done_arg, uint8_t sct, uint8_t sc)
{
	struct vbdev_lvol_hub_resv_exec *ctx = done_arg;

	spdk_bdev_io_complete_nvme_status(ctx->bdev_io, 0, sct, sc);
	free(ctx);
}

/* A reservation command of another node, arriving on this node's hublvol */
static void
vbdev_lvol_hub_resv_request(struct spdk_lvol *hub, struct spdk_bdev_io *bdev_io)
{
	struct spdk_lvol_store *lvs = hub->lvol_store;
	struct spdk_nvme_cmd *cmd = &bdev_io->u.nvme_passthru.cmd;
	uint16_t id = cmd->cdw10 & 0xffff;
	struct spdk_lvol *org;
	struct vbdev_lvol_hub_resv_exec *ctx;
	struct lvol_store_bdev *lvs_bdev;
	uint8_t state[VBDEV_LVOL_HUB_RESV_FETCH_LEN];
	size_t len;

	if (!hub->hublvol) {
		vbdev_lvol_hub_resv_complete(bdev_io, 0, SPDK_NVME_SC_INVALID_OPCODE);
		return;
	}
	if (!lvs->leader) {
		/* Only the leader answers for the state; the asking node polls again */
		vbdev_lvol_hub_resv_complete(bdev_io, 0, SPDK_NVME_SC_NAMESPACE_NOT_READY);
		return;
	}
	org = id != 0 && id < SPDK_COUNTOF(lvs->lvol_map.lvol) ? lvs->lvol_map.lvol[id] : NULL;
	if (org == NULL) {
		vbdev_lvol_hub_resv_complete(bdev_io, 0, SPDK_NVME_SC_INVALID_FIELD);
		return;
	}

	switch (cmd->opc) {
	case VBDEV_LVOL_HUB_OPC_RESV_EPOCH:
		lvs_bdev = vbdev_get_lvs_bdev_by_lvs(lvs);
		vbdev_lvol_hub_resv_complete(bdev_io, lvs_bdev ? vbdev_lvol_resv_epoch(lvs_bdev) : 0,
					     SPDK_NVME_SC_SUCCESS);
		return;
	case VBDEV_LVOL_HUB_OPC_RESV_FETCH:
		pthread_mutex_lock(&g_resv_mutex);
		len = org->resv_cache ? org->resv_cache_len : 0;
		if (len > sizeof(state) || len > vbdev_lvol_hub_io_len(bdev_io)) {
			pthread_mutex_unlock(&g_resv_mutex);
			vbdev_lvol_hub_resv_complete(bdev_io, 0, SPDK_NVME_SC_INVALID_FIELD);
			return;
		}
		if (len > 0) {
			memcpy(state, org->resv_cache, len);
		}
		pthread_mutex_unlock(&g_resv_mutex);
		if (len > 0) {
			vbdev_lvol_hub_io_copy(bdev_io, state, len, true);
		}
		vbdev_lvol_hub_resv_complete(bdev_io, (uint32_t)len, SPDK_NVME_SC_SUCCESS);
		return;
	case VBDEV_LVOL_HUB_OPC_RESV_EXEC:
		if (g_resv_exec_cb == NULL || org->bdev == NULL) {
			vbdev_lvol_hub_resv_complete(bdev_io, 0, SPDK_NVME_SC_INVALID_OPCODE);
			return;
		}
		if (vbdev_lvol_hub_io_len(bdev_io) < sizeof(struct vbdev_lvol_resv_exec_msg)) {
			vbdev_lvol_hub_resv_complete(bdev_io, 0, SPDK_NVME_SC_INVALID_FIELD);
			return;
		}
		ctx = calloc(1, sizeof(*ctx));
		if (ctx == NULL) {
			vbdev_lvol_hub_resv_complete(bdev_io, 0, SPDK_NVME_SC_INTERNAL_DEVICE_ERROR);
			return;
		}
		ctx->bdev_io = bdev_io;
		vbdev_lvol_hub_io_copy(bdev_io, &ctx->msg, sizeof(ctx->msg), false);
		ctx->msg.hostnqn[sizeof(ctx->msg.hostnqn) - 1] = '\0';
		if (from_le32(&ctx->msg.magic) != VBDEV_LVOL_RESV_EXEC_MAGIC ||
		    ctx->msg.version != VBDEV_LVOL_RESV_EXEC_VERSION ||
		    ctx->msg.data_len > sizeof(ctx->msg.data)) {
			free(ctx);
			vbdev_lvol_hub_resv_complete(bdev_io, 0, SPDK_NVME_SC_INVALID_FIELD);
			return;
		}
		g_resv_exec_cb(org->bdev, &ctx->msg, vbdev_lvol_hub_resv_exec_done, ctx, g_resv_exec_ctx);
		return;
	default:
		vbdev_lvol_hub_resv_complete(bdev_io, 0, SPDK_NVME_SC_INVALID_OPCODE);
		return;
	}
}

/* What a node that is not the leader keeps to ask the leader over the hub: the I/O
 * channel on the hub's descriptor, the thread it was got on and is given back on,
 * the commands in flight on it, and the poll in progress. It is allocated apart from
 * its lvol_store_bdev so that a command completing after the lvolstore went away
 * finds lvs_bdev NULL instead of freed memory, and it is freed once nothing holds it.
 *
 * The channel goes back as soon as nothing is in flight on it and the hub it was got
 * on is no longer the usable one: bdev_nvme cannot delete a hub path while a channel
 * on it is held, and a node restart then aborts on the secondary. */
struct vbdev_lvol_resv_hub {
	struct lvol_store_bdev	*lvs_bdev;	/* NULL once the lvolstore is gone */
	struct spdk_bdev_desc	*desc;
	struct spdk_io_channel	*ch;
	struct spdk_thread	*thread;
	uint32_t		inflight;
	bool			release;	/* give ch back once nothing is in flight */
	bool			detach_pending;	/* the lvolstore went away on another thread */

	uint32_t		epoch_seen;
	bool			epoch_valid;
	bool			sync_busy;
	bool			fetch_failed;
	uint32_t		fetch_pending;

	/* A hub that keeps failing is asked less often: fail_streak sync rounds in a row
	 * failed, and skip_polls polls pass before the next ask. */
	uint32_t		fail_streak;
	uint32_t		skip_polls;
};

/* How a sync round with the leader ended. The first failure is retried on the next
 * poll and each further one doubles the polls skipped, up to
 * VBDEV_LVOL_RESV_SYNC_MAX_SKIP, so a leader that cannot answer is not asked every
 * 200 ms; the state of the streak is logged when it starts and when it ends, not on
 * every poll. */
static void
vbdev_lvol_resv_sync_round_done(struct vbdev_lvol_resv_hub *hub, bool ok)
{
	const char *lvs = hub->lvs_bdev != NULL && hub->lvs_bdev->lvs != NULL ?
			  hub->lvs_bdev->lvs->name : "?";
	uint32_t shift;

	if (ok) {
		if (hub->fail_streak > 0) {
			SPDK_NOTICELOG("Lvolstore %s: reservation sync with the leader works again "
				       "after %u failed rounds\n", lvs, hub->fail_streak);
		}
		hub->fail_streak = 0;
		hub->skip_polls = 0;
		return;
	}
	if (hub->fail_streak == 0) {
		SPDK_NOTICELOG("Lvolstore %s: reservation sync with the leader failed; asking "
			       "less often until it answers\n", lvs);
	}
	if (hub->fail_streak < UINT32_MAX) {
		hub->fail_streak++;
	}
	shift = spdk_min(hub->fail_streak - 1, 16u);
	hub->skip_polls = spdk_min((1u << shift) - 1, (uint32_t)VBDEV_LVOL_RESV_SYNC_MAX_SKIP);
}

static struct vbdev_lvol_resv_hub *
vbdev_lvol_resv_hub_of(struct lvol_store_bdev *lvs_bdev)
{
	if (lvs_bdev->resv_detached) {
		return NULL;
	}
	if (lvs_bdev->resv_hub == NULL) {
		lvs_bdev->resv_hub = calloc(1, sizeof(*lvs_bdev->resv_hub));
		if (lvs_bdev->resv_hub != NULL) {
			lvs_bdev->resv_hub->lvs_bdev = lvs_bdev;
		}
	}
	return lvs_bdev->resv_hub;
}

/* Gives the channel back when it is due, and frees the hub once its lvolstore is gone
 * and nothing holds it. Runs on hub->thread whenever hub->ch is set. */
static void
vbdev_lvol_resv_hub_settle(struct vbdev_lvol_resv_hub *hub)
{
	if (hub->ch != NULL && hub->inflight == 0 && (hub->release || hub->lvs_bdev == NULL)) {
		spdk_put_io_channel(hub->ch);
		hub->ch = NULL;
		hub->desc = NULL;
		hub->release = false;
	}
	if (hub->lvs_bdev == NULL && hub->ch == NULL && hub->inflight == 0 && !hub->detach_pending) {
		free(hub);
	}
}

/* The channel to the leader's hublvol, kept per lvolstore while that hub stays
 * connected. NULL while the hub is not usable, and while a channel got on an earlier
 * hub still has commands in flight. Runs on the lvolstore's thread. */
static struct spdk_io_channel *
vbdev_lvol_resv_hub_channel(struct lvol_store_bdev *lvs_bdev)
{
	struct spdk_redirect_dev *dev = &lvs_bdev->lvs->hub_dev;
	struct vbdev_lvol_resv_hub *hub = vbdev_lvol_resv_hub_of(lvs_bdev);

	if (hub == NULL) {
		return NULL;
	}
	if (hub->ch != NULL &&
	    (hub->release || dev->state != HUBLVOL_CONNECTED || dev->desc != hub->desc)) {
		hub->release = true;
		vbdev_lvol_resv_hub_settle(hub);
		if (hub->ch != NULL) {
			return NULL;
		}
	}
	if (dev->state != HUBLVOL_CONNECTED || dev->desc == NULL) {
		return NULL;
	}
	if (hub->ch == NULL) {
		hub->ch = spdk_bdev_get_io_channel(dev->desc);
		if (hub->ch == NULL) {
			return NULL;
		}
		hub->desc = dev->desc;
		hub->thread = spdk_get_thread();
	}
	return hub->ch;
}

/* Gives the channel back once nothing is in flight on it: the hub was closed or lost.
 * Runs on the lvolstore's thread, where the channel was got. */
static void
vbdev_lvol_resv_hub_release_msg(void *arg)
{
	struct lvol_store_bdev *lvs_bdev = arg;

	/* The lvolstore may have been unloaded while the message was queued */
	if (!vbdev_lvol_resv_lvs_known(lvs_bdev) || lvs_bdev->resv_hub == NULL ||
	    lvs_bdev->resv_hub->ch == NULL) {
		return;
	}
	lvs_bdev->resv_hub->release = true;
	vbdev_lvol_resv_hub_settle(lvs_bdev->resv_hub);
}

/* The lvol library is about to close an lvolstore's hub descriptor, on its own
 * thread. The release is queued to the lvolstore's thread before the close, so it
 * runs before any later use of a descriptor that may reuse the same address. */
static void
vbdev_lvol_on_hub_close(struct spdk_lvol_store *lvs, void *ctx)
{
	struct lvol_store_bdev *lvs_bdev = vbdev_get_lvs_bdev_by_lvs(lvs);

	if (lvs_bdev == NULL || lvs_bdev->resv_hub == NULL || lvs_bdev->resv_hub->ch == NULL) {
		return;
	}
	spdk_thread_send_msg(lvs->thread, vbdev_lvol_resv_hub_release_msg, lvs_bdev);
}

static void
vbdev_lvol_resv_hub_detach_msg(void *arg)
{
	struct vbdev_lvol_resv_hub *hub = arg;

	hub->detach_pending = false;
	vbdev_lvol_resv_hub_settle(hub);
}

/* The lvolstore is going away: its hub channel goes back once nothing is in flight,
 * and the commands still out complete without it. */
static void
vbdev_lvol_resv_hub_detach(struct lvol_store_bdev *lvs_bdev)
{
	struct vbdev_lvol_resv_hub *hub = lvs_bdev->resv_hub;

	/* lib/lvol frees the lvs when it starts the blobstore unload or destroy, while
	 * lvs_bdev stays on g_spdk_lvol_pairs until that completes: from here on the
	 * poller and the queued messages must not follow lvs_bdev->lvs */
	lvs_bdev->resv_detached = true;
	if (hub == NULL) {
		return;
	}
	lvs_bdev->resv_hub = NULL;
	hub->lvs_bdev = NULL;
	if (hub->thread == NULL || hub->thread == spdk_get_thread()) {
		vbdev_lvol_resv_hub_settle(hub);
		return;
	}
	hub->detach_pending = true;
	spdk_thread_send_msg(hub->thread, vbdev_lvol_resv_hub_detach_msg, hub);
}

/* A hub command in flight, counted on its hub until it completes */
struct vbdev_lvol_resv_hub_req {
	struct vbdev_lvol_resv_hub	*hub;
	spdk_bdev_io_completion_cb	cb;
	void				*cb_arg;
};

static void
vbdev_lvol_resv_hub_cmd_done(struct spdk_bdev_io *bdev_io, bool success, void *cb_arg)
{
	struct vbdev_lvol_resv_hub_req *req = cb_arg;
	struct vbdev_lvol_resv_hub *hub = req->hub;

	assert(hub->inflight > 0);
	hub->inflight--;
	req->cb(bdev_io, success, req->cb_arg);
	free(req);
	vbdev_lvol_resv_hub_settle(hub);
}

static int
vbdev_lvol_resv_hub_cmd(struct lvol_store_bdev *lvs_bdev, uint8_t opc, uint16_t map_id,
			void *buf, size_t len, spdk_bdev_io_completion_cb cb, void *cb_arg)
{
	struct spdk_io_channel *ch = vbdev_lvol_resv_hub_channel(lvs_bdev);
	struct vbdev_lvol_resv_hub *hub = lvs_bdev->resv_hub;
	struct vbdev_lvol_resv_hub_req *req;
	struct spdk_nvme_cmd cmd = {};
	int rc;

	if (ch == NULL) {
		return -ENOTCONN;
	}
	req = calloc(1, sizeof(*req));
	if (req == NULL) {
		return -ENOMEM;
	}
	req->hub = hub;
	req->cb = cb;
	req->cb_arg = cb_arg;
	cmd.opc = opc;
	cmd.cdw10 = map_id;
	if (len > 0) {
		cmd.cdw12 = (uint32_t)(len / 4) - 1;	/* data length in dwords, 0's based */
	}
	hub->inflight++;
	rc = spdk_bdev_nvme_io_passthru(hub->desc, ch, &cmd, buf, len,
					vbdev_lvol_resv_hub_cmd_done, req);
	if (rc != 0) {
		hub->inflight--;
		free(req);
		vbdev_lvol_resv_hub_settle(hub);
	}
	return rc;
}

/* The status of a finished hub command, freeing it */
static bool
vbdev_lvol_resv_hub_status(struct spdk_bdev_io *bdev_io, uint32_t *cdw0, uint8_t *sct, uint8_t *sc)
{
	int isct, isc;

	spdk_bdev_io_get_nvme_status(bdev_io, cdw0, &isct, &isc);
	spdk_bdev_free_io(bdev_io);
	*sct = (uint8_t)isct;
	*sc = (uint8_t)isc;
	return isct == SPDK_NVME_SCT_GENERIC && isc == SPDK_NVME_SC_SUCCESS;
}

/* lvs_bdev is still registered and its lvolstore is not going away, so a message
 * queued earlier may use lvs_bdev->lvs */
static bool
vbdev_lvol_resv_lvs_known(struct lvol_store_bdev *lvs_bdev)
{
	struct lvol_store_bdev *it;

	TAILQ_FOREACH(it, &g_spdk_lvol_pairs, lvol_stores) {
		if (it == lvs_bdev) {
			return !lvs_bdev->resv_detached;
		}
	}
	return false;
}

struct vbdev_lvol_resv_fetch {
	struct vbdev_lvol_resv_hub	*hub;
	spdk_blob_id		blob_id;
	uint8_t			*buf;
	/* Set for the fetch that follows a forwarded command */
	struct vbdev_lvol_resv_fwd	*fwd;
};

struct vbdev_lvol_resv_fwd {
	struct lvol_store_bdev		*lvs_bdev;
	struct vbdev_lvol_resv_hub	*hub;	/* set once the exec is on the hub */
	spdk_blob_id			blob_id;
	uint16_t			map_id;
	uint8_t				*buf;
	struct spdk_thread		*thread;
	vbdev_lvol_resv_forward_cb	cb_fn;
	void				*cb_arg;
	int				rc;
	uint8_t				sct;
	uint8_t				sc;
	uint8_t				fetches;
};

static void vbdev_lvol_resv_forward_finish(struct vbdev_lvol_resv_fwd *fwd, int rc);
static int vbdev_lvol_resv_fetch(struct lvol_store_bdev *lvs_bdev, struct spdk_lvol *lvol,
				 struct vbdev_lvol_resv_fwd *fwd);

/*
 * After a forwarded command, the state the leader left has to be installed before the
 * host hears the answer. A fetch that fails, or whose state cannot be installed, is
 * asked again; a forward whose state never arrives fails.
 */
static void
vbdev_lvol_resv_forward_fetched(struct vbdev_lvol_resv_fwd *fwd,
				struct lvol_store_bdev *lvs_bdev, struct spdk_lvol *lvol,
				bool installed)
{
	if (lvs_bdev == NULL) {
		vbdev_lvol_resv_forward_finish(fwd, -ENODEV);
	} else if (installed) {
		vbdev_lvol_resv_forward_finish(fwd, 0);
	} else if (lvol == NULL) {
		vbdev_lvol_resv_forward_finish(fwd, -ENODEV);
	} else if (++fwd->fetches >= VBDEV_LVOL_RESV_FWD_FETCHES ||
		   vbdev_lvol_resv_fetch(lvs_bdev, lvol, fwd) != 0) {
		SPDK_ERRLOG("The state a forwarded reservation command left could not be fetched\n");
		vbdev_lvol_resv_forward_finish(fwd, -EIO);
	}
}

static void
vbdev_lvol_resv_fetch_done(struct spdk_bdev_io *bdev_io, bool success, void *cb_arg)
{
	struct vbdev_lvol_resv_fetch *f = cb_arg;
	struct vbdev_lvol_resv_hub *hub = f->hub;
	struct lvol_store_bdev *lvs_bdev = hub->lvs_bdev;
	struct spdk_lvol *lvol = NULL;
	uint32_t len;
	uint8_t sct, sc;
	bool ok = vbdev_lvol_resv_hub_status(bdev_io, &len, &sct, &sc);
	bool installed = false;
	int rc;

	if (lvs_bdev != NULL) {
		lvol = vbdev_lvol_resv_find(lvs_bdev->lvs, f->blob_id);
	}
	if (ok && len == 0) {
		/* The leader holds no state for the lvol: there is nothing to enforce */
		installed = true;
	} else if (ok && len <= VBDEV_LVOL_HUB_RESV_FETCH_LEN && lvol != NULL &&
		   lvol->bdev != NULL) {
		/* An older state than the one held is not installed, and need not be; a
		 * node that became the leader meanwhile holds the stored state itself */
		rc = vbdev_lvol_resv_install(lvol->bdev, f->buf, len);
		installed = rc >= 0 || rc == -EPERM;
	}

	if (f->fwd != NULL) {
		vbdev_lvol_resv_forward_fetched(f->fwd, lvs_bdev, lvol, installed);
	} else {
		/* A state that arrived but could not be installed fails the round like a
		 * fetch that failed: otherwise the epoch is taken as seen and the state is
		 * never asked for again while the leader's epoch stays the same. */
		if (!ok || (!installed && lvol != NULL && lvol->bdev != NULL)) {
			hub->fetch_failed = true;
		}
		assert(hub->fetch_pending > 0);
		if (--hub->fetch_pending == 0) {
			if (!hub->fetch_failed) {
				hub->epoch_valid = true;
			}
			hub->sync_busy = false;
			vbdev_lvol_resv_sync_round_done(hub, !hub->fetch_failed);
		}
	}
	spdk_dma_free(f->buf);
	free(f);
}

static int
vbdev_lvol_resv_fetch(struct lvol_store_bdev *lvs_bdev, struct spdk_lvol *lvol,
		      struct vbdev_lvol_resv_fwd *fwd)
{
	struct vbdev_lvol_resv_fetch *f;
	int rc;

	f = calloc(1, sizeof(*f));
	if (f == NULL) {
		return -ENOMEM;
	}
	f->buf = spdk_dma_zmalloc(VBDEV_LVOL_HUB_RESV_FETCH_LEN, 0x1000, NULL);
	if (f->buf == NULL) {
		free(f);
		return -ENOMEM;
	}
	f->hub = vbdev_lvol_resv_hub_of(lvs_bdev);
	if (f->hub == NULL) {
		spdk_dma_free(f->buf);
		free(f);
		return -ENOMEM;
	}
	f->blob_id = lvol->blob_id;
	f->fwd = fwd;
	rc = vbdev_lvol_resv_hub_cmd(lvs_bdev, VBDEV_LVOL_HUB_OPC_RESV_FETCH, lvol->map_id, f->buf,
				     VBDEV_LVOL_HUB_RESV_FETCH_LEN, vbdev_lvol_resv_fetch_done, f);
	if (rc != 0) {
		spdk_dma_free(f->buf);
		free(f);
	}
	return rc;
}

static void
vbdev_lvol_resv_epoch_done(struct spdk_bdev_io *bdev_io, bool success, void *cb_arg)
{
	struct vbdev_lvol_resv_hub *hub = cb_arg;
	struct lvol_store_bdev *lvs_bdev = hub->lvs_bdev;
	struct spdk_lvol *lvol;
	uint32_t epoch;
	uint8_t sct, sc;

	if (!vbdev_lvol_resv_hub_status(bdev_io, &epoch, &sct, &sc) || lvs_bdev == NULL) {
		hub->sync_busy = false;
		if (lvs_bdev != NULL) {
			vbdev_lvol_resv_sync_round_done(hub, false);
		}
		return;
	}
	if (hub->epoch_valid && epoch == hub->epoch_seen && !hub->fetch_failed) {
		hub->sync_busy = false;
		vbdev_lvol_resv_sync_round_done(hub, true);
		return;
	}

	/* The leader stored a change, or this node has not fetched since it started
	 * asking: fetch every lvol's state, keeping only what is newer */
	hub->epoch_seen = epoch;
	hub->epoch_valid = false;
	hub->fetch_failed = false;
	hub->fetch_pending = 1;	/* held until every fetch is issued */
	TAILQ_FOREACH(lvol, &lvs_bdev->lvs->lvols, link) {
		if (lvol->map_id == 0 || lvol->bdev == NULL || lvol->hublvol) {
			continue;
		}
		hub->fetch_pending++;
		if (vbdev_lvol_resv_fetch(lvs_bdev, lvol, NULL) != 0) {
			hub->fetch_pending--;
			hub->fetch_failed = true;
		}
	}
	if (--hub->fetch_pending == 0) {
		hub->epoch_valid = !hub->fetch_failed;
		hub->sync_busy = false;
		vbdev_lvol_resv_sync_round_done(hub, !hub->fetch_failed);
	}
}

/* One poll of a node that is not the leader: ask the leader's epoch over the hub,
 * and fetch the lvols' state when it changed. Runs on the lvolstore's thread. */
static void
vbdev_lvol_resv_sync_lvs(struct lvol_store_bdev *lvs_bdev)
{
	struct spdk_lvol_store *lvs = lvs_bdev->lvs;
	struct spdk_lvol *lvol;
	uint16_t map_id = 0;

	struct vbdev_lvol_resv_hub *hub;

	if (lvs == NULL || lvs->leader) {
		return;
	}
	hub = vbdev_lvol_resv_hub_of(lvs_bdev);
	if (hub == NULL || hub->sync_busy) {
		return;
	}
	if (hub->skip_polls > 0) {
		hub->skip_polls--;
		return;
	}
	TAILQ_FOREACH(lvol, &lvs->lvols, link) {
		if (lvol->map_id != 0 && !lvol->hublvol) {
			map_id = lvol->map_id;
			break;
		}
	}
	if (map_id == 0) {
		return;
	}
	hub->sync_busy = true;
	if (vbdev_lvol_resv_hub_cmd(lvs_bdev, VBDEV_LVOL_HUB_OPC_RESV_EPOCH, map_id, NULL, 0,
				    vbdev_lvol_resv_epoch_done, hub) != 0) {
		hub->sync_busy = false;
		vbdev_lvol_resv_sync_round_done(hub, false);
	}
}

static void
vbdev_lvol_resv_sync_msg(void *arg)
{
	struct lvol_store_bdev *lvs_bdev = arg;

	/* The lvolstore may have been unloaded while the message was queued */
	if (vbdev_lvol_resv_lvs_known(lvs_bdev)) {
		vbdev_lvol_resv_sync_lvs(lvs_bdev);
	}
}

static int
vbdev_lvol_resv_sync_poll(void *arg)
{
	struct lvol_store_bdev *lvs_bdev;

	if (g_resv_changed_cb == NULL) {
		return SPDK_POLLER_IDLE;
	}
	TAILQ_FOREACH(lvs_bdev, &g_spdk_lvol_pairs, lvol_stores) {
		struct vbdev_lvol_resv_hub *hub = lvs_bdev->resv_hub;

		/* An lvolstore being removed may have its lvs freed already */
		if (lvs_bdev->lvs == NULL || lvs_bdev->resv_detached) {
			continue;
		}
		/* A channel on a hub that is gone or replaced goes back, as does one this
		 * node kept from before it became the leader, which asks no one */
		if (hub != NULL && hub->ch != NULL &&
		    (lvs_bdev->lvs->leader || lvs_bdev->lvs->hub_dev.state != HUBLVOL_CONNECTED ||
		     lvs_bdev->lvs->hub_dev.desc != hub->desc)) {
			spdk_thread_send_msg(lvs_bdev->lvs->thread, vbdev_lvol_resv_hub_release_msg,
					     lvs_bdev);
			continue;
		}
		if (lvs_bdev->lvs->leader || (hub != NULL && hub->sync_busy) ||
		    lvs_bdev->lvs->hub_dev.state != HUBLVOL_CONNECTED) {
			continue;
		}
		spdk_thread_send_msg(lvs_bdev->lvs->thread, vbdev_lvol_resv_sync_msg, lvs_bdev);
	}
	return SPDK_POLLER_BUSY;
}

static void
vbdev_lvol_resv_forward_complete(void *arg)
{
	struct vbdev_lvol_resv_fwd *fwd = arg;

	fwd->cb_fn(fwd->cb_arg, fwd->rc, fwd->sct, fwd->sc);
	spdk_dma_free(fwd->buf);
	free(fwd);
}

static void
vbdev_lvol_resv_forward_finish(struct vbdev_lvol_resv_fwd *fwd, int rc)
{
	fwd->rc = rc;
	spdk_thread_send_msg(fwd->thread, vbdev_lvol_resv_forward_complete, fwd);
}

static void
vbdev_lvol_resv_exec_sent(struct spdk_bdev_io *bdev_io, bool success, void *cb_arg)
{
	struct vbdev_lvol_resv_fwd *fwd = cb_arg;
	struct spdk_lvol *lvol;
	uint32_t cdw0;

	struct lvol_store_bdev *lvs_bdev = fwd->hub->lvs_bdev;

	vbdev_lvol_resv_hub_status(bdev_io, &cdw0, &fwd->sct, &fwd->sc);
	if (lvs_bdev == NULL) {
		vbdev_lvol_resv_forward_finish(fwd, -ENODEV);
		return;
	}
	/* Whatever the leader answered, fetch the state it holds now, so this node
	 * enforces it before the host hears the answer */
	lvol = vbdev_lvol_resv_find(lvs_bdev->lvs, fwd->blob_id);
	if (lvol == NULL) {
		vbdev_lvol_resv_forward_finish(fwd, -ENODEV);
	} else if (vbdev_lvol_resv_fetch(lvs_bdev, lvol, fwd) != 0) {
		vbdev_lvol_resv_forward_finish(fwd, -EIO);
	}
}

static void
vbdev_lvol_resv_forward_msg(void *arg)
{
	struct vbdev_lvol_resv_fwd *fwd = arg;
	int rc;

	if (!vbdev_lvol_resv_lvs_known(fwd->lvs_bdev)) {
		vbdev_lvol_resv_forward_finish(fwd, -ENODEV);
		return;
	}
	fwd->hub = vbdev_lvol_resv_hub_of(fwd->lvs_bdev);
	rc = vbdev_lvol_resv_hub_cmd(fwd->lvs_bdev, VBDEV_LVOL_HUB_OPC_RESV_EXEC, fwd->map_id,
				     fwd->buf, 512, vbdev_lvol_resv_exec_sent, fwd);
	if (rc != 0) {
		vbdev_lvol_resv_forward_finish(fwd, rc);
	}
}

void
vbdev_lvol_resv_forward(struct spdk_bdev *bdev, const struct vbdev_lvol_resv_exec_msg *msg,
			vbdev_lvol_resv_forward_cb cb_fn, void *cb_arg)
{
	struct spdk_lvol *lvol = vbdev_lvol_get_from_bdev(bdev);
	struct lvol_store_bdev *lvs_bdev = lvol ? vbdev_get_lvs_bdev_by_lvs(lvol->lvol_store) : NULL;
	struct vbdev_lvol_resv_fwd *fwd;

	if (lvs_bdev == NULL || lvol->map_id == 0) {
		cb_fn(cb_arg, -ENODEV, 0, 0);
		return;
	}
	fwd = calloc(1, sizeof(*fwd));
	if (fwd == NULL) {
		cb_fn(cb_arg, -ENOMEM, 0, 0);
		return;
	}
	fwd->buf = spdk_dma_zmalloc(512, 0x1000, NULL);
	if (fwd->buf == NULL) {
		free(fwd);
		cb_fn(cb_arg, -ENOMEM, 0, 0);
		return;
	}
	memcpy(fwd->buf, msg, sizeof(*msg));
	fwd->lvs_bdev = lvs_bdev;
	fwd->blob_id = lvol->blob_id;
	fwd->map_id = lvol->map_id;
	fwd->thread = spdk_get_thread();
	fwd->cb_fn = cb_fn;
	fwd->cb_arg = cb_arg;
	spdk_thread_send_msg(lvol->lvol_store->thread, vbdev_lvol_resv_forward_msg, fwd);
}

static int
vbdev_lvs_init(void)
{
	spdk_lvs_set_refresh_cb(vbdev_lvol_on_lvs_refresh, NULL);
	spdk_lvs_set_hub_close_cb(vbdev_lvol_on_hub_close, NULL);
	if (g_resv_sync_poller == NULL) {
		g_resv_sync_poller = SPDK_POLLER_REGISTER(vbdev_lvol_resv_sync_poll, NULL,
				     VBDEV_LVOL_RESV_SYNC_PERIOD_US);
	}
	return 0;
}

static void vbdev_lvs_fini_start_iter(struct lvol_store_bdev *lvs_bdev);

static void
vbdev_lvs_fini_start_unload_cb(void *cb_arg, int lvserrno)
{
	struct lvol_store_bdev *lvs_bdev = cb_arg;
	struct lvol_store_bdev *next_lvs_bdev = vbdev_lvol_store_next(lvs_bdev);

	if (lvserrno != 0) {
		SPDK_INFOLOG(vbdev_lvol, "Lvol store removed with error: %d.\n", lvserrno);
	}

	TAILQ_REMOVE(&g_spdk_lvol_pairs, lvs_bdev, lvol_stores);
	free(lvs_bdev);

	vbdev_lvs_fini_start_iter(next_lvs_bdev);
}

static void
vbdev_lvs_fini_start_iter(struct lvol_store_bdev *lvs_bdev)
{
	struct spdk_lvol_store *lvs;

	while (lvs_bdev != NULL) {
		lvs = lvs_bdev->lvs;

		if (_vbdev_lvs_are_lvols_closed(lvs)) {
			vbdev_lvol_resv_hub_detach(lvs_bdev);
			spdk_lvs_unload(lvs, vbdev_lvs_fini_start_unload_cb, lvs_bdev);
			return;
		}
		lvs_bdev = vbdev_lvol_store_next(lvs_bdev);
	}

	spdk_bdev_module_fini_start_done();
}

static void
vbdev_lvs_fini_start(void)
{
	g_shutdown_started = true;
	spdk_poller_unregister(&g_resv_sync_poller);

	vbdev_lvs_fini_start_iter(vbdev_lvol_store_first());
}

/* Module-wide settings for save_config, so a restart from the saved config
 * keeps them: the partial-transfer whole-cluster threshold (a node-wide
 * tunable; every other replication setting is a parameter of each transfer
 * RPC). */
static int
vbdev_lvs_config_json(struct spdk_json_write_ctx *w)
{
	spdk_json_write_object_begin(w);
	spdk_json_write_named_string(w, "method", "bdev_lvol_set_xfer_whole_cluster_pct");
	spdk_json_write_named_object_begin(w, "params");
	spdk_json_write_named_uint32(w, "pct", spdk_lvol_get_xfer_whole_cluster_pct());
	spdk_json_write_object_end(w);
	spdk_json_write_object_end(w);
	return 0;
}

static int
vbdev_lvs_get_ctx_size(void)
{
	return sizeof(struct vbdev_lvol_io);
}

static void
_vbdev_lvs_examine_done(struct spdk_lvs_req *req, int lvserrno)
{
	req->cb_fn(req->cb_arg, lvserrno);
}

static void
_vbdev_lvs_examine_failed(void *cb_arg, int lvserrno)
{
	struct spdk_lvs_req *req = cb_arg;

	_vbdev_lvs_examine_done(req, req->lvserrno);
}

static void
_vbdev_lvs_examine_finish(void *cb_arg, struct spdk_lvol *lvol, int lvolerrno)
{
	struct spdk_lvs_req *req = cb_arg;
	struct spdk_lvol_store *lvs = req->lvol_store;

	if (lvolerrno != 0) {
		TAILQ_REMOVE(&lvs->lvols, lvol, link);
		if (lvolerrno == -ENOMEM) {
			TAILQ_INSERT_TAIL(&lvs->retry_open_lvols, lvol, link);
			return;
		}
		SPDK_ERRLOG("Error opening lvol %s\n", lvol->unique_id);
		lvs->lvol_count--;
		free(lvol);
		goto end;
	}

	if (_create_lvol_disk(lvol, false)) {
		SPDK_ERRLOG("Cannot create bdev for lvol %s\n", lvol->unique_id);
		lvs->lvol_count--;
		goto end;
	}

	lvs->lvols_opened++;
	SPDK_INFOLOG(vbdev_lvol, "Opening lvol %s succeeded\n", lvol->unique_id);

end:
	if (!TAILQ_EMPTY(&lvs->retry_open_lvols)) {
		lvol = TAILQ_FIRST(&lvs->retry_open_lvols);
		TAILQ_REMOVE(&lvs->retry_open_lvols, lvol, link);
		TAILQ_INSERT_HEAD(&lvs->lvols, lvol, link);
		spdk_lvol_open(lvol, _vbdev_lvs_examine_finish, req);
		return;
	}
	if (lvs->lvols_opened >= lvs->lvol_count) {
		SPDK_NOTICELOG("Opening lvols finished\n");
		_vbdev_lvs_examine_done(req, 0);
	}
}

/* Walks a tree of clones that are no longer degraded to create bdevs. */
static int
create_esnap_clone_lvol_disks(void *ctx, struct spdk_lvol *lvol)
{
	struct spdk_bdev *bdev = ctx;
	int rc;

	rc = _create_lvol_disk(lvol, false);
	if (rc != 0) {
		SPDK_ERRLOG("lvol %s: failed to create bdev after esnap hotplug of %s: %d\n",
			    lvol->unique_id, spdk_bdev_get_name(bdev), rc);
		/* Do not prevent creation of other clones in case of one failure. */
		return 0;
	}

	return spdk_lvol_iter_immediate_clones(lvol, create_esnap_clone_lvol_disks, ctx);
}

static void
vbdev_lvs_hotplug(void *ctx, struct spdk_lvol *lvol, int lvolerrno)
{
	struct spdk_bdev *esnap_clone_bdev = ctx;

	if (lvolerrno != 0) {
		SPDK_ERRLOG("lvol %s: during examine of bdev %s: not creating clone bdev due to "
			    "error %d\n", lvol->unique_id, spdk_bdev_get_name(esnap_clone_bdev),
			    lvolerrno);
		return;
	}
	create_esnap_clone_lvol_disks(esnap_clone_bdev, lvol);
}

static void
vbdev_lvs_examine_config(struct spdk_bdev *bdev)
{
	char uuid_str[SPDK_UUID_STRING_LEN];

	spdk_uuid_fmt_lower(uuid_str, sizeof(uuid_str), &bdev->uuid);

	if (spdk_lvs_notify_hotplug(uuid_str, sizeof(uuid_str), vbdev_lvs_hotplug, bdev)) {
		SPDK_INFOLOG(vbdev_lvol, "bdev %s: claimed by one or more esnap clones\n",
			     uuid_str);
	}
	spdk_bdev_module_examine_done(&g_lvol_if);
}

static void
_vbdev_lvs_examine_cb(void *arg, struct spdk_lvol_store *lvol_store, int lvserrno)
{
	struct lvol_store_bdev *lvs_bdev;
	struct spdk_lvs_with_handle_req *req = (struct spdk_lvs_with_handle_req *)arg;
	struct spdk_lvol *lvol, *tmp;
	struct spdk_lvs_req *ori_req = req->cb_arg;

	if (lvserrno == -EEXIST) {
		SPDK_INFOLOG(vbdev_lvol,
			     "Name for lvolstore on device %s conflicts with name for already loaded lvs\n",
			     req->base_bdev->name);
		/* On error blobstore destroys bs_dev itself */
		_vbdev_lvs_examine_done(ori_req, lvserrno);
		goto end;
	} else if (lvserrno != 0) {
		SPDK_INFOLOG(vbdev_lvol, "Lvol store not found on %s\n", req->base_bdev->name);
		/* On error blobstore destroys bs_dev itself */
		_vbdev_lvs_examine_done(ori_req, lvserrno);
		goto end;
	}

	lvserrno = spdk_bs_bdev_claim(lvol_store->bs_dev, &g_lvol_if);
	if (lvserrno != 0) {
		SPDK_INFOLOG(vbdev_lvol, "Lvol store base bdev already claimed by another bdev\n");
		ori_req->lvserrno = lvserrno;
		spdk_lvs_unload(lvol_store, _vbdev_lvs_examine_failed, ori_req);
		goto end;
	}

	lvs_bdev = calloc(1, sizeof(*lvs_bdev));
	if (!lvs_bdev) {
		SPDK_ERRLOG("Cannot alloc memory for lvs_bdev\n");
		ori_req->lvserrno = lvserrno;
		spdk_lvs_unload(lvol_store, _vbdev_lvs_examine_failed, ori_req);
		goto end;
	}

	lvs_bdev->lvs = lvol_store;
	lvs_bdev->bdev = req->base_bdev;

	TAILQ_INSERT_TAIL(&g_spdk_lvol_pairs, lvs_bdev, lvol_stores);

	SPDK_INFOLOG(vbdev_lvol, "Lvol store found on %s - begin parsing\n",
		     req->base_bdev->name);

	lvol_store->lvols_opened = 0;

	ori_req->lvol_store = lvol_store;

	if (TAILQ_EMPTY(&lvol_store->lvols)) {
		SPDK_INFOLOG(vbdev_lvol, "Lvol store examination done\n");
		_vbdev_lvs_examine_done(ori_req, 0);
	} else {
		/* Open all lvols */
		TAILQ_FOREACH_SAFE(lvol, &lvol_store->lvols, link, tmp) {
			// spdk_lvol_open(lvol, _vbdev_lvs_examine_finish, ori_req);
			lvol->ref_count++;
			_vbdev_lvs_examine_finish(ori_req, lvol, 0);
		}
	}

end:
	free(req);
}

static void
_vbdev_lvs_examine(struct spdk_bdev *bdev, struct spdk_lvs_req *ori_req,
		   void (*action)(struct spdk_bs_dev *bs_dev, spdk_lvs_op_with_handle_complete cb_fn, void *cb_arg))
{
	struct spdk_bs_dev *bs_dev;
	struct spdk_lvs_with_handle_req *req;
	int rc;

	req = calloc(1, sizeof(*req));
	if (req == NULL) {
		SPDK_ERRLOG("Cannot alloc memory for vbdev lvol store request pointer\n");
		_vbdev_lvs_examine_done(ori_req, -ENOMEM);
		return;
	}

	rc = spdk_bdev_create_bs_dev_ext(bdev->name, vbdev_lvs_base_bdev_event_cb,
					 NULL, &bs_dev);
	if (rc < 0) {
		SPDK_INFOLOG(vbdev_lvol, "Cannot create bs dev on %s\n", bdev->name);
		_vbdev_lvs_examine_done(ori_req, rc);
		free(req);
		return;
	}

	req->base_bdev = bdev;
	req->cb_arg = ori_req;

	action(bs_dev, _vbdev_lvs_examine_cb, req);
}

static void
vbdev_lvs_examine_done(void *arg, int lvserrno)
{
	struct spdk_lvs_req *req = arg;

	spdk_bdev_module_examine_done(&g_lvol_if);
	free(req);
}

static void
vbdev_lvs_load(struct spdk_bs_dev *bs_dev, spdk_lvs_op_with_handle_complete cb_fn, void *cb_arg)
{
	struct spdk_lvs_opts lvs_opts;

	spdk_lvs_opts_init(&lvs_opts);
	lvs_opts.esnap_bs_dev_create = vbdev_lvol_esnap_dev_create;
	spdk_lvs_load_ext(bs_dev, &lvs_opts, cb_fn, cb_arg);
}

static void
vbdev_lvs_examine_disk(struct spdk_bdev *bdev)
{
	struct spdk_lvs_req *req;

	if (spdk_bdev_get_md_size(bdev) != 0) {
		SPDK_INFOLOG(vbdev_lvol, "Cannot create bs dev on %s\n which is formatted with metadata",
			     bdev->name);
		spdk_bdev_module_examine_done(&g_lvol_if);
		return;
	}

	req = calloc(1, sizeof(*req));
	if (req == NULL) {
		SPDK_ERRLOG("Cannot alloc memory for vbdev lvol store request pointer\n");
		spdk_bdev_module_examine_done(&g_lvol_if);
		return;
	}

	req->cb_fn = vbdev_lvs_examine_done;
	req->cb_arg = req;

	_vbdev_lvs_examine(bdev, req, vbdev_lvs_load);
}

struct spdk_lvol *
vbdev_lvol_get_from_bdev(struct spdk_bdev *bdev)
{
	if (!bdev || bdev->module != &g_lvol_if) {
		return NULL;
	}

	if (bdev->ctxt == NULL) {
		SPDK_ERRLOG("No lvol ctx assigned to bdev %s\n", bdev->name);
		return NULL;
	}

	return (struct spdk_lvol *)bdev->ctxt;
}

/* Begin degraded blobstore device */

/*
 * When an external snapshot is missing, an instance of bs_dev_degraded is used as the blob's
 * back_bs_dev. No bdev is registered, so there should be no IO nor requests for channels. The main
 * purposes of this device are to prevent blobstore from hitting fatal runtime errors and to
 * indicate that the blob is degraded via the is_degraded() callback.
 */

static void
bs_dev_degraded_read(struct spdk_bs_dev *dev, struct spdk_io_channel *channel, void *payload,
		     uint64_t lba, uint32_t lba_count, struct spdk_bs_dev_cb_args *cb_args, struct spdk_bs_io_opts *bs_io_opts)
{
	assert(false);
	cb_args->cb_fn(cb_args->channel, cb_args->cb_arg, -EIO);
}

static void
bs_dev_degraded_readv(struct spdk_bs_dev *dev, struct spdk_io_channel *channel,
		      struct iovec *iov, int iovcnt, uint64_t lba, uint32_t lba_count,
		      struct spdk_bs_dev_cb_args *cb_args, struct spdk_bs_io_opts *bs_io_opts)
{
	assert(false);
	cb_args->cb_fn(cb_args->channel, cb_args->cb_arg, -EIO);
}

static void
bs_dev_degraded_readv_ext(struct spdk_bs_dev *dev, struct spdk_io_channel *channel,
			  struct iovec *iov, int iovcnt, uint64_t lba, uint32_t lba_count,
			  struct spdk_bs_dev_cb_args *cb_args,
			  struct spdk_blob_ext_io_opts *io_opts, struct spdk_bs_io_opts *bs_io_opts)
{
	assert(false);
	cb_args->cb_fn(cb_args->channel, cb_args->cb_arg, -EIO);
}

static bool
bs_dev_degraded_is_zeroes(struct spdk_bs_dev *dev, uint64_t lba, uint64_t lba_count)
{
	assert(false);
	return false;
}

static bool
bs_dev_degraded_is_range_valid(struct spdk_bs_dev *dev, uint64_t lba, uint64_t lba_count)
{
	assert(false);
	return false;
}

static struct spdk_io_channel *
bs_dev_degraded_create_channel(struct spdk_bs_dev *bs_dev)
{
	assert(false);
	return NULL;
}

static void
bs_dev_degraded_destroy_channel(struct spdk_bs_dev *bs_dev, struct spdk_io_channel *channel)
{
	assert(false);
}

static void
bs_dev_degraded_destroy(struct spdk_bs_dev *bs_dev)
{
}

static bool
bs_dev_degraded_is_degraded(struct spdk_bs_dev *bs_dev)
{
	return true;
}

static struct spdk_bs_dev bs_dev_degraded = {
	.create_channel = bs_dev_degraded_create_channel,
	.destroy_channel = bs_dev_degraded_destroy_channel,
	.destroy = bs_dev_degraded_destroy,
	.read = bs_dev_degraded_read,
	.readv = bs_dev_degraded_readv,
	.readv_ext = bs_dev_degraded_readv_ext,
	.is_zeroes = bs_dev_degraded_is_zeroes,
	.is_range_valid = bs_dev_degraded_is_range_valid,
	.is_degraded = bs_dev_degraded_is_degraded,
	/* Make the device as large as possible without risk of uint64 overflow. */
	.blockcnt = UINT64_MAX / 512,
	/* Prevent divide by zero errors calculating LBAs that will never be read. */
	.blocklen = 512,
};

/* End degraded blobstore device */

/* Begin external snapshot support */

static void
vbdev_lvol_esnap_bdev_event_cb(enum spdk_bdev_event_type type, struct spdk_bdev *bdev,
			       void *event_ctx)
{
	SPDK_NOTICELOG("bdev name (%s) received unsupported event type %d\n",
		       spdk_bdev_get_name(bdev), type);
}

int
vbdev_lvol_esnap_dev_create(void *bs_ctx, void *blob_ctx, struct spdk_blob *blob,
			    const void *esnap_id, uint32_t id_len,
			    struct spdk_bs_dev **_bs_dev)
{
	struct spdk_lvol_store	*lvs = bs_ctx;
	struct spdk_lvol	*lvol = blob_ctx;
	struct spdk_bs_dev	*bs_dev = NULL;
	struct spdk_uuid	uuid;
	int			rc;
	char			uuid_str[SPDK_UUID_STRING_LEN] = { 0 };

	if (esnap_id == NULL) {
		SPDK_ERRLOG("lvol %s: NULL esnap ID\n", lvol->unique_id);
		return -EINVAL;
	}

	/* Guard against arbitrary names and unterminated UUID strings */
	if (id_len != SPDK_UUID_STRING_LEN) {
		SPDK_ERRLOG("lvol %s: Invalid esnap ID length (%u)\n", lvol->unique_id, id_len);
		return -EINVAL;
	}

	if (spdk_uuid_parse(&uuid, esnap_id)) {
		SPDK_ERRLOG("lvol %s: Invalid esnap ID: not a UUID\n", lvol->unique_id);
		return -EINVAL;
	}

	/* Format the UUID the same as it is in the bdev names tree. */
	spdk_uuid_fmt_lower(uuid_str, sizeof(uuid_str), &uuid);
	if (strcmp(uuid_str, esnap_id) != 0) {
		SPDK_WARNLOG("lvol %s: esnap_id '%*s' does not match parsed uuid '%s'\n",
			     lvol->unique_id, SPDK_UUID_STRING_LEN, (const char *)esnap_id,
			     uuid_str);
		assert(false);
	}

	rc = spdk_bdev_create_bs_dev(uuid_str, false, NULL, 0,
				     vbdev_lvol_esnap_bdev_event_cb, NULL, &bs_dev);
	if (rc != 0) {
		goto fail;
	}

	rc = spdk_bs_bdev_claim(bs_dev, &g_lvol_if);
	if (rc != 0) {
		SPDK_ERRLOG("lvol %s: unable to claim esnap bdev '%s': %d\n", lvol->unique_id,
			    uuid_str, rc);
		bs_dev->destroy(bs_dev);
		goto fail;
	}

	*_bs_dev = bs_dev;
	return 0;

fail:
	/* Unable to open or claim the bdev. This lvol is degraded. */
	bs_dev = &bs_dev_degraded;
	SPDK_NOTICELOG("lvol %s: bdev %s not available: lvol is degraded\n", lvol->unique_id,
		       uuid_str);

	/*
	 * Be sure not to call spdk_lvs_missing_add() on an lvol that is already degraded. This can
	 * lead to a cycle in the degraded_lvols tailq.
	 */
	if (lvol->degraded_set == NULL) {
		rc = spdk_lvs_esnap_missing_add(lvs, lvol, uuid_str, sizeof(uuid_str));
		if (rc != 0) {
			SPDK_NOTICELOG("lvol %s: unable to register missing esnap device %s: "
				       "it will not be hotplugged if added later\n",
				       lvol->unique_id, uuid_str);
		}
	}

	*_bs_dev = bs_dev;
	return 0;
}

/* End external snapshot support */

static void
_vbdev_lvol_shallow_copy_base_bdev_event_cb(enum spdk_bdev_event_type type, struct spdk_bdev *bdev,
		void *event_ctx)
{
}

static void
_vbdev_lvol_shallow_copy_cb(void *cb_arg, int lvolerrno)
{
	struct spdk_lvol_copy_req *req = cb_arg;
	struct spdk_lvol *lvol = req->lvol;

	if (lvolerrno != 0) {
		SPDK_ERRLOG("Could not make a shallow copy of lvol %s due to error: %d\n",
			    lvol->name, lvolerrno);
	}

	req->ext_dev->destroy(req->ext_dev);
	req->cb_fn(req->cb_arg, lvolerrno);
	free(req);
}

int
vbdev_lvol_shallow_copy(struct spdk_lvol *lvol, const char *bdev_name,
			spdk_blob_shallow_copy_status status_cb_fn, void *status_cb_arg,
			spdk_lvol_op_complete cb_fn, void *cb_arg)
{
	struct spdk_bs_dev *ext_dev;
	struct spdk_lvol_copy_req *req;
	int rc;

	if (lvol == NULL) {
		SPDK_ERRLOG("lvol must not be NULL\n");
		return -EINVAL;
	}

	if (bdev_name == NULL) {
		SPDK_ERRLOG("lvol %s, bdev name must not be NULL\n", lvol->name);
		return -EINVAL;
	}

	assert(lvol->bdev != NULL);

	req = calloc(1, sizeof(*req));
	if (req == NULL) {
		SPDK_ERRLOG("lvol %s, cannot alloc memory for lvol copy request\n", lvol->name);
		return -ENOMEM;
	}

	rc = spdk_bdev_create_bs_dev_ext(bdev_name, _vbdev_lvol_shallow_copy_base_bdev_event_cb,
					 NULL, &ext_dev);
	if (rc < 0) {
		SPDK_ERRLOG("lvol %s, cannot create blobstore block device from bdev %s\n", lvol->name, bdev_name);
		free(req);
		return rc;
	}

	rc = spdk_bs_bdev_claim(ext_dev, &g_lvol_if);
	if (rc != 0) {
		SPDK_ERRLOG("lvol %s, unable to claim bdev %s, error %d\n", lvol->name, bdev_name, rc);
		ext_dev->destroy(ext_dev);
		free(req);
		return rc;
	}

	req->cb_fn = cb_fn;
	req->cb_arg = cb_arg;
	req->lvol = lvol;
	req->ext_dev = ext_dev;

	rc = spdk_lvol_shallow_copy(lvol, ext_dev, status_cb_fn, status_cb_arg, _vbdev_lvol_shallow_copy_cb,
				    req);

	if (rc < 0) {
		ext_dev->destroy(ext_dev);
		free(req);
	}

	return rc;
}

void
vbdev_lvol_set_external_parent(struct spdk_lvol *lvol, const char *esnap_name,
			       spdk_lvol_op_complete cb_fn, void *cb_arg)
{
	struct spdk_bdev_desc *desc;
	struct spdk_bdev *bdev;
	char bdev_uuid[SPDK_UUID_STRING_LEN];
	int rc;

	rc = spdk_bdev_open_ext(esnap_name, false, ignore_bdev_event_cb, NULL, &desc);
	if (rc != 0) {
		SPDK_ERRLOG("bdev '%s' could not be opened: error %d\n", esnap_name, rc);
		cb_fn(cb_arg, -ENODEV);
		return;
	}
	bdev = spdk_bdev_desc_get_bdev(desc);

	rc = spdk_uuid_fmt_lower(bdev_uuid, sizeof(bdev_uuid), spdk_bdev_get_uuid(bdev));
	if (rc != 0) {
		spdk_bdev_close(desc);
		SPDK_ERRLOG("bdev %s: unable to parse UUID\n", esnap_name);
		assert(false);
		cb_fn(cb_arg, -ENODEV);
		return;
	}

	/*
	 * If lvol store is not loaded from disk, and so vbdev_lvs_load is not called, these
	 * assignments are necessary to let vbdev_lvol_esnap_dev_create be called.
	 */
	lvol->lvol_store->load_esnaps = true;
	lvol->lvol_store->esnap_bs_dev_create = vbdev_lvol_esnap_dev_create;

	spdk_lvol_set_external_parent(lvol, bdev_uuid, sizeof(bdev_uuid), cb_fn, cb_arg);

	spdk_bdev_close(desc);
}

void vbdev_lvol_set_io_priority_class(struct spdk_lvol *lvol) {
	spdk_blob_set_io_priority_class(lvol->blob, lvol->priority_class);
}

SPDK_LOG_REGISTER_COMPONENT(vbdev_lvol)
