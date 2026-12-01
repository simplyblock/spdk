/*   SPDX-License-Identifier: BSD-3-Clause
 *   Copyright (C) 2026 simplyblock GmbH.
 *   All rights reserved.
 */

/*
 * The reservation lvol of an lvolstore: its on-disk format, and how it is created on
 * the leader, registered on the other nodes and found on examine. See
 * vbdev_lvol_resv_lvol.h.
 */

#include "spdk/stdinc.h"
#include "spdk/blob.h"
#include "spdk/crc32.h"
#include "spdk/env.h"
#include "spdk/log.h"
#include "spdk/thread.h"
#include "spdk/string.h"
#include "spdk/json.h"
#include "spdk/endian.h"
#include "spdk_internal/lvolstore.h"

#include "vbdev_lvol.h"
#include "vbdev_lvol_resv_lvol.h"

/* The reservation lvol attached to an lvolstore */
struct vbdev_lvol_resv_store {
	struct spdk_lvol		*lvol;
	/* Where the blobstore channel was got; all IO runs here */
	struct spdk_thread		*thread;
	struct spdk_io_channel		*ch;
	/* A 4 KiB block in io units of the blobstore */
	uint64_t			block_units;
	/* Block 0 as last written or read */
	struct vbdev_lvol_resv_hdr	*hdr;
	uint32_t			inflight;
	/* The lvolstore is going away: free once nothing is in flight */
	bool				detached;

	/* Buffers of the one chain that runs at a time: a write, a poll or a load */
	struct vbdev_lvol_resv_hdr	*io_hdr;
	struct vbdev_lvol_resv_slot	*io_slot;
	bool				busy;
	/* Block 0 carries ACTIVE: the leader writes slots, not the xattr */
	bool				active;
	/* bdev_lvol_resv_activate is writing every slot */
	bool				activating;
	/* Every slot was loaded and the poller reads block 0 */
	bool				polling;
	struct spdk_poller		*poller;
	/* The global_gen and counters of the last poll that applied every changed slot */
	uint64_t			seen_gen;
	uint8_t				seen_counters[VBDEV_LVOL_RESV_GROUPS];
	bool				have_seen;
	TAILQ_HEAD(, vbdev_lvol_resv_wr) writes;
	/* The bdev is claimed by the lvol module */
	bool				claimed;
	/* Called once the store is freed: the reservation lvol may close */
	vbdev_lvol_resv_lvol_done	freed_cb;
	void				*freed_arg;
};

static void vbdev_lvol_resv_kick(struct vbdev_lvol_resv_store *store);
static void vbdev_lvol_resv_fail_writes(struct vbdev_lvol_resv_store *store, int rc);

static uint32_t
vbdev_lvol_resv_crc(const void *buf)
{
	return spdk_crc32c_update(buf, VBDEV_LVOL_RESV_BLOCK - sizeof(uint32_t), ~0u) ^ ~0u;
}

void
vbdev_lvol_resv_hdr_init(struct vbdev_lvol_resv_hdr *hdr, const struct spdk_uuid *lvs_uuid,
			 uint64_t global_gen, uint16_t flags)
{
	memset(hdr, 0, sizeof(*hdr));
	hdr->magic = VBDEV_LVOL_RESV_HDR_MAGIC;
	hdr->version = VBDEV_LVOL_RESV_LVOL_VERSION;
	hdr->flags = flags;
	hdr->global_gen = global_gen;
	memcpy(hdr->lvs_uuid, lvs_uuid, sizeof(hdr->lvs_uuid));
}

void
vbdev_lvol_resv_hdr_bump(struct vbdev_lvol_resv_hdr *hdr, uint16_t map_id)
{
	hdr->counters[map_id / VBDEV_LVOL_RESV_MAP_IDS_PER_GROUP]++;
}

uint8_t
vbdev_lvol_resv_hdr_counter(const struct vbdev_lvol_resv_hdr *hdr, uint16_t map_id)
{
	return hdr->counters[map_id / VBDEV_LVOL_RESV_MAP_IDS_PER_GROUP];
}

void
vbdev_lvol_resv_hdr_seal(struct vbdev_lvol_resv_hdr *hdr)
{
	hdr->crc = vbdev_lvol_resv_crc(hdr);
}

int
vbdev_lvol_resv_hdr_check(const struct vbdev_lvol_resv_hdr *hdr, const struct spdk_uuid *lvs_uuid)
{
	if (hdr->magic != VBDEV_LVOL_RESV_HDR_MAGIC || hdr->crc != vbdev_lvol_resv_crc(hdr)) {
		return -EILSEQ;
	}
	if (hdr->version != VBDEV_LVOL_RESV_LVOL_VERSION) {
		return -ENOTSUP;
	}
	if (memcmp(hdr->lvs_uuid, lvs_uuid, sizeof(hdr->lvs_uuid)) != 0) {
		return -EXDEV;
	}
	return 0;
}

int
vbdev_lvol_resv_slot_encode(struct vbdev_lvol_resv_slot *slot, uint16_t map_id,
			    const struct spdk_uuid *lvol_uuid, uint64_t slot_gen,
			    const void *state, size_t len)
{
	if (len > VBDEV_LVOL_RESV_STATE_MAX) {
		return -EINVAL;
	}
	memset(slot, 0, sizeof(*slot));
	slot->magic = VBDEV_LVOL_RESV_SLOT_MAGIC;
	slot->version = VBDEV_LVOL_RESV_LVOL_VERSION;
	slot->state_len = (uint16_t)len;
	slot->slot_gen = slot_gen;
	slot->map_id = map_id;
	memcpy(slot->lvol_uuid, lvol_uuid, sizeof(slot->lvol_uuid));
	if (len > 0) {
		memcpy(slot->state, state, len);
	}
	slot->crc = vbdev_lvol_resv_crc(slot);
	return 0;
}

int
vbdev_lvol_resv_slot_check(const struct vbdev_lvol_resv_slot *slot, uint16_t map_id,
			   const struct spdk_uuid *lvol_uuid, const void **state,
			   size_t *len, uint64_t *slot_gen)
{
	if (slot->magic != VBDEV_LVOL_RESV_SLOT_MAGIC) {
		/* Never written: a freshly allocated thick lvol */
		return -ENOENT;
	}
	if (slot->crc != vbdev_lvol_resv_crc(slot)) {
		return -EILSEQ;
	}
	if (slot->version != VBDEV_LVOL_RESV_LVOL_VERSION) {
		return -ENOTSUP;
	}
	if (slot->map_id != map_id || slot->state_len > VBDEV_LVOL_RESV_STATE_MAX) {
		return -EINVAL;
	}
	if (memcmp(slot->lvol_uuid, lvol_uuid, sizeof(slot->lvol_uuid)) != 0 ||
	    slot->state_len == 0) {
		/* An old lvol's slot, or an empty one */
		return -ENOENT;
	}
	*state = slot->state;
	*len = slot->state_len;
	*slot_gen = slot->slot_gen;
	return 0;
}

bool
vbdev_lvol_resv_lvol_is_marked(struct spdk_lvol *lvol)
{
	const void *value;
	size_t len;

	if (lvol == NULL || lvol->blob == NULL) {
		return false;
	}
	return spdk_blob_get_xattr_value(lvol->blob, VBDEV_LVOL_RESV_LVOL_XATTR, &value, &len) == 0;
}

struct spdk_lvol *
vbdev_lvol_resv_lvol_get(struct spdk_lvol_store *lvs)
{
	struct lvol_store_bdev *lvs_bdev = vbdev_get_lvs_bdev_by_lvs(lvs);

	if (lvs_bdev == NULL || lvs_bdev->resv_store == NULL || lvs_bdev->resv_store->detached) {
		return NULL;
	}
	return lvs_bdev->resv_store->lvol;
}

static void
vbdev_lvol_resv_store_free(struct vbdev_lvol_resv_store *store)
{
	vbdev_lvol_resv_lvol_done freed_cb = store->freed_cb;
	void *freed_arg = store->freed_arg;

	vbdev_lvol_resv_fail_writes(store, -ENODEV);
	if (store->ch != NULL) {
		spdk_put_io_channel(store->ch);
	}
	spdk_dma_free(store->hdr);
	spdk_dma_free(store->io_hdr);
	spdk_dma_free(store->io_slot);
	free(store);
	if (freed_cb != NULL) {
		freed_cb(freed_arg, 0);
	}
}

/* On the store's thread, where its IO completes: free it now or at the last
 * completion */
static void
vbdev_lvol_resv_store_release(void *arg)
{
	struct vbdev_lvol_resv_store *store = arg;

	store->detached = true;
	spdk_poller_unregister(&store->poller);
	vbdev_lvol_resv_fail_writes(store, -ENODEV);
	if (store->inflight == 0) {
		vbdev_lvol_resv_store_free(store);
	}
}

int
vbdev_lvol_resv_lvol_attach(struct spdk_lvol *lvol)
{
	struct spdk_lvol_store *lvs = lvol->lvol_store;
	struct lvol_store_bdev *lvs_bdev = vbdev_get_lvs_bdev_by_lvs(lvs);
	struct vbdev_lvol_resv_store *store;
	uint64_t io_unit;

	if (lvs_bdev == NULL) {
		return -ENODEV;
	}
	if (lvs_bdev->resv_store != NULL) {
		return lvs_bdev->resv_store->lvol == lvol ? 0 : -EEXIST;
	}
	io_unit = spdk_bs_get_io_unit_size(lvs->blobstore);
	if (io_unit == 0 || io_unit > VBDEV_LVOL_RESV_BLOCK || VBDEV_LVOL_RESV_BLOCK % io_unit != 0) {
		return -EINVAL;
	}
	store = calloc(1, sizeof(*store));
	if (store == NULL) {
		return -ENOMEM;
	}
	TAILQ_INIT(&store->writes);
	store->hdr = spdk_dma_zmalloc(sizeof(*store->hdr), VBDEV_LVOL_RESV_BLOCK, NULL);
	store->io_hdr = spdk_dma_zmalloc(sizeof(*store->io_hdr), VBDEV_LVOL_RESV_BLOCK, NULL);
	store->io_slot = spdk_dma_zmalloc(sizeof(*store->io_slot), VBDEV_LVOL_RESV_BLOCK, NULL);
	store->ch = spdk_bs_alloc_io_channel(lvs->blobstore);
	if (store->hdr == NULL || store->io_hdr == NULL || store->io_slot == NULL ||
	    store->ch == NULL) {
		vbdev_lvol_resv_store_free(store);
		return -ENOMEM;
	}
	store->lvol = lvol;
	store->thread = spdk_get_thread();
	store->block_units = VBDEV_LVOL_RESV_BLOCK / io_unit;
	lvs_bdev->resv_store = store;
	/* Nothing may export or write it through the bdev, e.g. as a namespace */
	if (vbdev_lvol_resv_claim(lvol) != 0) {
		SPDK_ERRLOG("Lvolstore %s: the reservation lvol's bdev is already claimed\n", lvs->name);
	} else {
		store->claimed = true;
	}
	SPDK_NOTICELOG("Lvolstore %s: reservation lvol %s (blob %" PRIu64 ", map id %u) attached\n",
		       lvs->name, lvol->unique_id, lvol->blob_id, lvol->map_id);
	return 0;
}

bool
vbdev_lvol_resv_lvol_is_attached(struct spdk_lvol *lvol)
{
	struct lvol_store_bdev *lvs_bdev = vbdev_get_lvs_bdev_by_lvs(lvol->lvol_store);

	return lvs_bdev != NULL && lvs_bdev->resv_store != NULL &&
	       lvs_bdev->resv_store->lvol == lvol;
}

void
vbdev_lvol_resv_lvol_unclaim(struct spdk_lvol_store *lvs)
{
	struct lvol_store_bdev *lvs_bdev = vbdev_get_lvs_bdev_by_lvs(lvs);
	struct vbdev_lvol_resv_store *store = lvs_bdev ? lvs_bdev->resv_store : NULL;

	if (store != NULL && store->claimed) {
		vbdev_lvol_resv_unclaim_bdev(store->lvol);
		store->claimed = false;
	}
}

void
vbdev_lvol_resv_lvol_detach(struct lvol_store_bdev *lvs_bdev, vbdev_lvol_resv_lvol_done cb_fn,
			    void *cb_arg)
{
	struct vbdev_lvol_resv_store *store = lvs_bdev ? lvs_bdev->resv_store : NULL;

	if (store == NULL) {
		if (cb_fn != NULL) {
			cb_fn(cb_arg, 0);
		}
		return;
	}
	lvs_bdev->resv_store = NULL;
	/* No reservation lvol: no lease to keep */
	__atomic_store_n(&store->lvol->lvol_store->resv_lease, false, __ATOMIC_RELEASE);
	store->freed_cb = cb_fn;
	store->freed_arg = cb_arg;
	if (store->thread != spdk_get_thread()) {
		spdk_thread_send_msg(store->thread, vbdev_lvol_resv_store_release, store);
	} else {
		vbdev_lvol_resv_store_release(store);
	}
}

/* An operation of the create or register RPC */
struct vbdev_lvol_resv_op {
	struct spdk_lvol_store		*lvs;
	struct spdk_lvol		*lvol;
	struct vbdev_lvol_resv_store	*store;
	struct spdk_thread		*thread;
	vbdev_lvol_resv_lvol_cb		cb_fn;
	void				*cb_arg;
	int				rc;
	bool				write;
};

static void
vbdev_lvol_resv_op_complete(void *arg)
{
	struct vbdev_lvol_resv_op *op = arg;

	op->cb_fn(op->cb_arg, op->lvol, op->rc);
	free(op);
}

static void
vbdev_lvol_resv_op_finish(struct vbdev_lvol_resv_op *op, int rc)
{
	op->rc = rc;
	if (op->thread != spdk_get_thread()) {
		spdk_thread_send_msg(op->thread, vbdev_lvol_resv_op_complete, op);
	} else {
		vbdev_lvol_resv_op_complete(op);
	}
}

/* An lvol of lvs by name or blob id */
static struct spdk_lvol *
vbdev_lvol_resv_lvol_find(struct spdk_lvol_store *lvs, const char *name, uint64_t blob_id)
{
	struct spdk_lvol *lvol;

	TAILQ_FOREACH(lvol, &lvs->lvols, link) {
		if ((name != NULL && strncmp(lvol->name, name, SPDK_LVOL_NAME_MAX) == 0) ||
		    (blob_id != 0 && lvol->blob_id == blob_id)) {
			return lvol;
		}
	}
	return NULL;
}

/* Block 0 was written (create) or read (register) */
static void
vbdev_lvol_resv_hdr_done(void *cb_arg, int bserrno)
{
	struct vbdev_lvol_resv_op *op = cb_arg;
	struct vbdev_lvol_resv_store *store = op->store;
	int rc = bserrno;

	assert(store->inflight > 0);
	store->inflight--;
	if (store->detached) {
		if (store->inflight == 0) {
			vbdev_lvol_resv_store_free(store);
		}
		vbdev_lvol_resv_op_finish(op, -ENODEV);
		return;
	}
	if (rc == 0 && !op->write) {
		rc = vbdev_lvol_resv_hdr_check(store->hdr, &op->lvs->uuid);
		if (rc != 0) {
			SPDK_ERRLOG("Lvolstore %s: block 0 of the reservation lvol is not valid: %s\n",
				    op->lvs->name, spdk_strerror(-rc));
		}
	}
	if (rc == 0 && !op->write && (store->hdr->flags & VBDEV_LVOL_RESV_HDR_ACTIVE)) {
		/* A node registering after the activation (a restart): load and poll */
		vbdev_lvol_resv_lvol_load(op->lvs);
	}
	if (rc != 0) {
		SPDK_ERRLOG("Lvolstore %s: reservation lvol %s %s failed: %s\n", op->lvs->name,
			    op->write ? "create" : "register", op->write ? "write" : "read",
			    spdk_strerror(-rc));
		/* Not attached: a retry of the RPC does it again on the same lvol */
		vbdev_lvol_resv_lvol_detach(vbdev_get_lvs_bdev_by_lvs(op->lvs), NULL, NULL);
	}
	vbdev_lvol_resv_op_finish(op, rc);
}

/* The lvol exists and carries the marker: attach it and write (create) or read
 * (register) block 0 */
static void
vbdev_lvol_resv_hdr_io(struct vbdev_lvol_resv_op *op)
{
	struct lvol_store_bdev *lvs_bdev = vbdev_get_lvs_bdev_by_lvs(op->lvs);
	int rc;

	rc = vbdev_lvol_resv_lvol_attach(op->lvol);
	if (rc != 0) {
		vbdev_lvol_resv_op_finish(op, rc);
		return;
	}
	op->store = lvs_bdev->resv_store;
	op->store->inflight++;
	if (op->write) {
		vbdev_lvol_resv_hdr_init(op->store->hdr, &op->lvs->uuid, 1, 0);
		vbdev_lvol_resv_hdr_seal(op->store->hdr);
		spdk_blob_io_write(op->lvol->blob, op->store->ch, op->store->hdr, 0,
				   op->store->block_units, vbdev_lvol_resv_hdr_done, op);
	} else {
		spdk_blob_io_read(op->lvol->blob, op->store->ch, op->store->hdr, 0,
				  op->store->block_units, vbdev_lvol_resv_hdr_done, op);
	}
}

static void
vbdev_lvol_resv_marked(void *cb_arg, int bserrno)
{
	struct vbdev_lvol_resv_op *op = cb_arg;

	if (bserrno != 0) {
		SPDK_ERRLOG("Lvolstore %s: marking the reservation lvol failed: %s\n",
			    op->lvs->name, spdk_strerror(-bserrno));
		vbdev_lvol_resv_op_finish(op, bserrno);
		return;
	}
	vbdev_lvol_resv_hdr_io(op);
}

/* Sets the marker; a lvol that has the name but not the marker is one whose create
 * stopped before this step */
static void
vbdev_lvol_resv_mark(struct vbdev_lvol_resv_op *op)
{
	uint32_t version = VBDEV_LVOL_RESV_LVOL_VERSION;
	int rc;

	rc = spdk_blob_set_xattr(op->lvol->blob, VBDEV_LVOL_RESV_LVOL_XATTR, &version,
				 sizeof(version));
	if (rc != 0) {
		vbdev_lvol_resv_op_finish(op, rc);
		return;
	}
	spdk_blob_sync_md(op->lvol->blob, true, vbdev_lvol_resv_marked, op);
}

static void
vbdev_lvol_resv_created(void *cb_arg, struct spdk_lvol *lvol, int lvolerrno)
{
	struct vbdev_lvol_resv_op *op = cb_arg;

	if (lvolerrno != 0) {
		SPDK_ERRLOG("Lvolstore %s: creating the reservation lvol failed: %s\n",
			    op->lvs->name, spdk_strerror(-lvolerrno));
		vbdev_lvol_resv_op_finish(op, lvolerrno);
		return;
	}
	op->lvol = lvol;
	vbdev_lvol_resv_mark(op);
}

static struct vbdev_lvol_resv_op *
vbdev_lvol_resv_op_alloc(struct spdk_lvol_store *lvs, bool write, vbdev_lvol_resv_lvol_cb cb_fn,
			 void *cb_arg)
{
	struct vbdev_lvol_resv_op *op = calloc(1, sizeof(*op));

	if (op == NULL) {
		cb_fn(cb_arg, NULL, -ENOMEM);
		return NULL;
	}
	op->lvs = lvs;
	op->write = write;
	op->thread = spdk_get_thread();
	op->cb_fn = cb_fn;
	op->cb_arg = cb_arg;
	return op;
}

/* Whether an lvol named like the reservation lvol is one whose create stopped
 * halfway: thick and exactly the reservation lvol's size. Anything else is a user's
 * lvol that happens to have the name, and is never written. */
static bool
vbdev_lvol_resv_lvol_shape_ok(struct spdk_lvol *lvol)
{
	struct spdk_blob_store *bs = lvol->lvol_store->blobstore;

	return !spdk_blob_is_thin_provisioned(lvol->blob) &&
	       spdk_blob_get_num_clusters(lvol->blob) * spdk_bs_get_cluster_size(bs) ==
	       VBDEV_LVOL_RESV_LVOL_SIZE;
}

void
vbdev_lvol_resv_lvol_create(struct spdk_lvol_store *lvs, vbdev_lvol_resv_lvol_cb cb_fn,
			    void *cb_arg)
{
	struct spdk_lvol *lvol = vbdev_lvol_resv_lvol_get(lvs);
	struct vbdev_lvol_resv_op *op;
	int rc;

	if (lvol != NULL) {
		cb_fn(cb_arg, lvol, -EEXIST);
		return;
	}
	if (!lvs->leader) {
		/* Only the leader allocates clusters and writes block 0 */
		cb_fn(cb_arg, NULL, -EPERM);
		return;
	}
	lvol = vbdev_lvol_resv_lvol_find(lvs, VBDEV_LVOL_RESV_LVOL_NAME, 0);
	if (lvol != NULL && !vbdev_lvol_resv_lvol_is_marked(lvol) &&
	    !vbdev_lvol_resv_lvol_shape_ok(lvol)) {
		SPDK_ERRLOG("Lvolstore %s: lvol %s is not a reservation lvol; cannot create one\n",
			    lvs->name, lvol->unique_id);
		cb_fn(cb_arg, NULL, -EEXIST);
		return;
	}
	op = vbdev_lvol_resv_op_alloc(lvs, true, cb_fn, cb_arg);
	if (op == NULL) {
		return;
	}
	if (lvol != NULL) {
		op->lvol = lvol;
		if (vbdev_lvol_resv_lvol_is_marked(lvol)) {
			/* Marked but not attached: an earlier create stopped before block 0 */
			vbdev_lvol_resv_hdr_io(op);
		} else {
			vbdev_lvol_resv_mark(op);
		}
		return;
	}
	/* Thick: every cluster is allocated now, so no reservation IO allocates later */
	rc = vbdev_lvol_create(lvs, VBDEV_LVOL_RESV_LVOL_NAME, VBDEV_LVOL_RESV_LVOL_SIZE, false,
			       LVOL_CLEAR_WITH_NONE, 0, 0, vbdev_lvol_resv_created, op);
	if (rc != 0) {
		vbdev_lvol_resv_op_finish(op, rc);
	}
}

static void
vbdev_lvol_resv_registered(void *cb_arg, struct spdk_lvol *lvol, int lvolerrno)
{
	struct vbdev_lvol_resv_op *op = cb_arg;

	if (lvolerrno != 0) {
		SPDK_ERRLOG("Lvolstore %s: registering the reservation lvol failed: %s\n",
			    op->lvs->name, spdk_strerror(-lvolerrno));
		vbdev_lvol_resv_op_finish(op, lvolerrno);
		return;
	}
	op->lvol = lvol;
	if (!vbdev_lvol_resv_lvol_is_marked(lvol)) {
		SPDK_ERRLOG("Lvolstore %s: lvol %s is not a reservation lvol\n", op->lvs->name,
			    lvol->unique_id);
		vbdev_lvol_resv_op_finish(op, -EINVAL);
		return;
	}
	vbdev_lvol_resv_hdr_io(op);
}

void
vbdev_lvol_resv_lvol_register(struct spdk_lvol_store *lvs, const char *uuid, uint64_t blob_id,
			      vbdev_lvol_resv_lvol_cb cb_fn, void *cb_arg)
{
	struct spdk_lvol *lvol = vbdev_lvol_resv_lvol_get(lvs);
	struct vbdev_lvol_resv_op *op;
	int rc;

	if (lvol != NULL) {
		cb_fn(cb_arg, lvol, -EEXIST);
		return;
	}
	op = vbdev_lvol_resv_op_alloc(lvs, false, cb_fn, cb_arg);
	if (op == NULL) {
		return;
	}
	lvol = vbdev_lvol_resv_lvol_find(lvs, NULL, blob_id);
	if (lvol != NULL) {
		/* Already open, e.g. through bdev_lvol_register */
		vbdev_lvol_resv_registered(op, lvol, 0);
		return;
	}
	rc = vbdev_lvol_register(lvs, VBDEV_LVOL_RESV_LVOL_NAME, uuid, blob_id, false,
				 LVOL_CLEAR_WITH_NONE, 0, vbdev_lvol_resv_registered, op);
	if (rc != 0) {
		vbdev_lvol_resv_op_finish(op, rc);
	}
}

/*
 * Activation, the leader's writes, and the polls and loads of the other nodes.
 *
 * Every chain of IO on the reservation lvol runs on the store's thread, one at a time
 * (store->busy): a write (read block 0, write the slot, write block 0), a poll (read
 * block 0, read the changed slots) or a load (read block 0, read every slot). Writes
 * wait in store->writes, so a reservation command and the activation never interleave
 * their slot and block 0 writes.
 */

static bool
vbdev_lvol_resv_store_usable(struct vbdev_lvol_resv_store *store)
{
	return store != NULL && !store->detached;
}

static struct vbdev_lvol_resv_store *
vbdev_lvol_resv_store_of(struct spdk_lvol_store *lvs)
{
	struct lvol_store_bdev *lvs_bdev = vbdev_get_lvs_bdev_by_lvs(lvs);
	struct vbdev_lvol_resv_store *store = lvs_bdev ? lvs_bdev->resv_store : NULL;

	return vbdev_lvol_resv_store_usable(store) ? store : NULL;
}

bool
vbdev_lvol_resv_lvol_writes_slots(struct spdk_lvol_store *lvs)
{
	struct vbdev_lvol_resv_store *store = vbdev_lvol_resv_store_of(lvs);

	return store != NULL && (store->active || store->activating);
}

bool
vbdev_lvol_resv_lvol_lease_expired(struct spdk_lvol_store *lvs)
{
	uint64_t start;

	if (!__atomic_load_n(&lvs->resv_lease, __ATOMIC_ACQUIRE)) {
		return false;
	}
	start = __atomic_load_n(&lvs->resv_lease_tsc, __ATOMIC_ACQUIRE);
	return spdk_get_ticks() - start >
	       VBDEV_LVOL_RESV_LEASE_US * spdk_get_ticks_hz() / SPDK_SEC_TO_USEC;
}

bool
vbdev_lvol_resv_lvol_polling(struct spdk_lvol_store *lvs)
{
	struct vbdev_lvol_resv_store *store = vbdev_lvol_resv_store_of(lvs);

	return store != NULL && store->polling;
}

/* Whether lvol has a slot: every lvol but the reservation lvol itself. Map id 0 is
 * the lvolstore's super blob, never a user lvol's; it is block 0's position. */
static bool
vbdev_lvol_resv_has_slot(struct vbdev_lvol_resv_store *store, struct spdk_lvol *lvol)
{
	return lvol != store->lvol && lvol->map_id != 0 && !vbdev_lvol_resv_lvol_is_marked(lvol);
}

static struct spdk_lvol *
vbdev_lvol_resv_by_blob(struct vbdev_lvol_resv_store *store, spdk_blob_id blob_id)
{
	struct spdk_lvol *lvol;

	TAILQ_FOREACH(lvol, &store->lvol->lvol_store->lvols, link) {
		if (lvol->blob_id == blob_id) {
			return lvol;
		}
	}
	return NULL;
}

/* Counts an IO of a chain in and out. Returns false if the store went away meanwhile:
 * the chain stops, and the last IO frees the store */
static void
vbdev_lvol_resv_io_start(struct vbdev_lvol_resv_store *store)
{
	store->inflight++;
}

static bool
vbdev_lvol_resv_io_end(struct vbdev_lvol_resv_store *store)
{
	assert(store->inflight > 0);
	store->inflight--;
	if (store->detached) {
		if (store->inflight == 0) {
			vbdev_lvol_resv_store_free(store);
		}
		return false;
	}
	return true;
}

/* ---- the leader's writes ---- */

typedef void (*vbdev_lvol_resv_wr_cb)(void *cb_arg, int rc);

struct vbdev_lvol_resv_wr {
	struct vbdev_lvol_resv_store	*store;
	/* 0: block 0 only */
	spdk_blob_id			blob_id;
	/* Write the state held in memory when the write runs, not when it was queued */
	bool				from_cache;
	void				*state;
	size_t				len;
	/* Flags block 0 gains with this write */
	uint16_t			set_flags;
	/* The activation this write belongs to; its last write sets ACTIVE only if every
	 * slot write before it succeeded */
	struct vbdev_lvol_resv_act	*act;
	/* Block 0 before this write's change, restored if the write fails */
	struct vbdev_lvol_resv_hdr	prev;
	void				*cache;
	vbdev_lvol_resv_wr_cb		cb_fn;
	void				*cb_arg;
	TAILQ_ENTRY(vbdev_lvol_resv_wr)	link;
};

struct vbdev_lvol_resv_act {
	struct vbdev_lvol_resv_store	*store;
	int				rc;
	vbdev_lvol_resv_lvol_done	cb_fn;
	void				*cb_arg;
};

static void
vbdev_lvol_resv_wr_free(struct vbdev_lvol_resv_wr *wr)
{
	free(wr->state);
	free(wr->cache);
	free(wr);
}

static void
vbdev_lvol_resv_fail_writes(struct vbdev_lvol_resv_store *store, int rc)
{
	struct vbdev_lvol_resv_wr *wr;

	while ((wr = TAILQ_FIRST(&store->writes)) != NULL) {
		TAILQ_REMOVE(&store->writes, wr, link);
		wr->cb_fn(wr->cb_arg, rc);
		vbdev_lvol_resv_wr_free(wr);
	}
}

static void
vbdev_lvol_resv_wr_done(struct vbdev_lvol_resv_wr *wr, int rc)
{
	struct vbdev_lvol_resv_store *store = wr->store;

	if (rc != 0 && !store->detached) {
		/* The next write starts from what was there before this one */
		memcpy(store->hdr, &wr->prev, sizeof(wr->prev));
	}
	if (rc == 0 && (wr->set_flags & VBDEV_LVOL_RESV_HDR_ACTIVE)) {
		store->active = true;
	}
	store->busy = false;
	wr->cb_fn(wr->cb_arg, rc);
	vbdev_lvol_resv_wr_free(wr);
	if (!store->detached) {
		vbdev_lvol_resv_kick(store);
	}
}

static void
vbdev_lvol_resv_wr_hdr_written(void *cb_arg, int bserrno)
{
	struct vbdev_lvol_resv_wr *wr = cb_arg;

	if (!vbdev_lvol_resv_io_end(wr->store)) {
		wr->store = NULL;
		wr->cb_fn(wr->cb_arg, -ENODEV);
		vbdev_lvol_resv_wr_free(wr);
		return;
	}
	vbdev_lvol_resv_wr_done(wr, bserrno);
}

static void
vbdev_lvol_resv_wr_write_hdr(struct vbdev_lvol_resv_wr *wr, struct spdk_lvol *lvol)
{
	struct vbdev_lvol_resv_store *store = wr->store;

	if (lvol != NULL) {
		vbdev_lvol_resv_hdr_bump(store->hdr, lvol->map_id);
	}
	store->hdr->global_gen++;
	store->hdr->flags |= wr->set_flags;
	vbdev_lvol_resv_hdr_seal(store->hdr);
	vbdev_lvol_resv_io_start(store);
	spdk_blob_io_write(store->lvol->blob, store->ch, store->hdr, 0, store->block_units,
			   vbdev_lvol_resv_wr_hdr_written, wr);
}

static void
vbdev_lvol_resv_wr_slot_written(void *cb_arg, int bserrno)
{
	struct vbdev_lvol_resv_wr *wr = cb_arg;
	struct spdk_lvol *lvol;

	if (!vbdev_lvol_resv_io_end(wr->store)) {
		wr->cb_fn(wr->cb_arg, -ENODEV);
		vbdev_lvol_resv_wr_free(wr);
		return;
	}
	if (bserrno != 0) {
		vbdev_lvol_resv_wr_done(wr, bserrno);
		return;
	}
	lvol = vbdev_lvol_resv_by_blob(wr->store, wr->blob_id);
	vbdev_lvol_resv_wr_write_hdr(wr, lvol);
}

/* Block 0 as it is on disk is the base of the change: another node may have led and
 * written since this node last read it */
static void
vbdev_lvol_resv_wr_base(struct vbdev_lvol_resv_wr *wr)
{
	struct vbdev_lvol_resv_store *store = wr->store;
	struct spdk_lvol_store *lvs = store->lvol->lvol_store;
	struct spdk_lvol *lvol;

	if (vbdev_lvol_resv_hdr_check(store->io_hdr, &lvs->uuid) == 0) {
		memcpy(store->hdr, store->io_hdr, sizeof(*store->hdr));
	} else if (vbdev_lvol_resv_hdr_check(store->hdr, &lvs->uuid) != 0) {
		/* Torn, and nothing valid in memory: rebuild it. Its global_gen starts
		 * over, below what the other nodes saw, so they read every slot again */
		SPDK_ERRLOG("Lvolstore %s: block 0 of the reservation lvol is torn; rebuilding it\n",
			    lvs->name);
		vbdev_lvol_resv_hdr_init(store->hdr, &lvs->uuid, 1,
					 store->active ? VBDEV_LVOL_RESV_HDR_ACTIVE : 0);
		TAILQ_FOREACH(lvol, &lvs->lvols, link) {
			if (vbdev_lvol_resv_has_slot(store, lvol)) {
				vbdev_lvol_resv_hdr_bump(store->hdr, lvol->map_id);
			}
		}
	} else {
		SPDK_ERRLOG("Lvolstore %s: block 0 of the reservation lvol is torn; writing the "
			    "copy held in memory\n", lvs->name);
	}
	memcpy(&wr->prev, store->hdr, sizeof(wr->prev));
}

static void
vbdev_lvol_resv_wr_hdr_read(void *cb_arg, int bserrno)
{
	struct vbdev_lvol_resv_wr *wr = cb_arg;
	struct vbdev_lvol_resv_store *store = wr->store;
	struct spdk_lvol *lvol = NULL;
	const void *state = wr->state;
	size_t len = wr->len;
	uint64_t gen = 0;
	int rc;

	if (!vbdev_lvol_resv_io_end(store)) {
		wr->cb_fn(wr->cb_arg, -ENODEV);
		vbdev_lvol_resv_wr_free(wr);
		return;
	}
	if (bserrno != 0) {
		vbdev_lvol_resv_wr_done(wr, bserrno);
		return;
	}
	if (wr->act != NULL && wr->blob_id == 0 && wr->act->rc != 0) {
		/* A slot of the activation failed: block 0 stays not active */
		vbdev_lvol_resv_wr_done(wr, wr->act->rc);
		return;
	}
	vbdev_lvol_resv_wr_base(wr);
	if (wr->blob_id == 0) {
		vbdev_lvol_resv_wr_write_hdr(wr, NULL);
		return;
	}
	lvol = vbdev_lvol_resv_by_blob(store, wr->blob_id);
	if (lvol == NULL || !vbdev_lvol_resv_has_slot(store, lvol)) {
		vbdev_lvol_resv_wr_done(wr, -ENODEV);
		return;
	}
	if (wr->from_cache) {
		rc = vbdev_lvol_resv_cache_copy(lvol, &wr->cache, &len);
		if (rc == -ENOENT) {
			len = 0;
		} else if (rc != 0) {
			vbdev_lvol_resv_wr_done(wr, rc);
			return;
		}
		state = wr->cache;
	}
	/* The slot's generation is the state's own, so a reader can order them */
	if (len > 0 && state != NULL) {
		(void)vbdev_lvol_resv_state_generation(state, len, &gen);
	}
	rc = vbdev_lvol_resv_slot_encode(store->io_slot, lvol->map_id, &lvol->uuid, gen, state, len);
	if (rc != 0) {
		vbdev_lvol_resv_wr_done(wr, rc);
		return;
	}
	vbdev_lvol_resv_io_start(store);
	spdk_blob_io_write(store->lvol->blob, store->ch, store->io_slot,
			   (uint64_t)lvol->map_id * store->block_units, store->block_units,
			   vbdev_lvol_resv_wr_slot_written, wr);
}

static void vbdev_lvol_resv_poll_start(struct vbdev_lvol_resv_store *store);

/* Starts the next queued write when no chain runs */
static void
vbdev_lvol_resv_kick(struct vbdev_lvol_resv_store *store)
{
	struct vbdev_lvol_resv_wr *wr;

	if (store->busy || store->detached) {
		return;
	}
	wr = TAILQ_FIRST(&store->writes);
	if (wr == NULL) {
		return;
	}
	TAILQ_REMOVE(&store->writes, wr, link);
	if (!store->lvol->lvol_store->leader) {
		/* Leadership moved while it waited */
		wr->cb_fn(wr->cb_arg, -EPERM);
		vbdev_lvol_resv_wr_free(wr);
		vbdev_lvol_resv_kick(store);
		return;
	}
	store->busy = true;
	vbdev_lvol_resv_io_start(store);
	spdk_blob_io_read(store->lvol->blob, store->ch, store->io_hdr, 0, store->block_units,
			  vbdev_lvol_resv_wr_hdr_read, wr);
}

static int
vbdev_lvol_resv_queue(struct vbdev_lvol_resv_store *store, spdk_blob_id blob_id, bool from_cache,
		      const void *state, size_t len, uint16_t set_flags,
		      struct vbdev_lvol_resv_act *act, vbdev_lvol_resv_wr_cb cb_fn, void *cb_arg)
{
	struct vbdev_lvol_resv_wr *wr;

	wr = calloc(1, sizeof(*wr));
	if (wr == NULL) {
		return -ENOMEM;
	}
	if (len > 0) {
		wr->state = malloc(len);
		if (wr->state == NULL) {
			free(wr);
			return -ENOMEM;
		}
		memcpy(wr->state, state, len);
	}
	wr->store = store;
	wr->blob_id = blob_id;
	wr->from_cache = from_cache;
	wr->len = len;
	wr->set_flags = set_flags;
	wr->act = act;
	wr->cb_fn = cb_fn;
	wr->cb_arg = cb_arg;
	TAILQ_INSERT_TAIL(&store->writes, wr, link);
	return 0;
}

/* A write from another thread: the queue lives on the store's thread */
struct vbdev_lvol_resv_write_msg {
	struct spdk_lvol_store		*lvs;
	spdk_blob_id			blob_id;
	struct spdk_thread		*thread;
	vbdev_lvol_resv_lvol_done	cb_fn;
	void				*cb_arg;
	int				rc;
	size_t				len;
	uint8_t				state[];
};

static void
vbdev_lvol_resv_write_complete(void *arg)
{
	struct vbdev_lvol_resv_write_msg *msg = arg;

	msg->cb_fn(msg->cb_arg, msg->rc);
	free(msg);
}

static void
vbdev_lvol_resv_write_done(void *cb_arg, int rc)
{
	struct vbdev_lvol_resv_write_msg *msg = cb_arg;

	msg->rc = rc;
	if (msg->thread != spdk_get_thread()) {
		spdk_thread_send_msg(msg->thread, vbdev_lvol_resv_write_complete, msg);
	} else {
		vbdev_lvol_resv_write_complete(msg);
	}
}

static void
vbdev_lvol_resv_write_msg(void *arg)
{
	struct vbdev_lvol_resv_write_msg *msg = arg;
	struct vbdev_lvol_resv_store *store = vbdev_lvol_resv_store_of(msg->lvs);
	int rc;

	if (store == NULL) {
		vbdev_lvol_resv_write_done(msg, -ENODEV);
		return;
	}
	rc = vbdev_lvol_resv_queue(store, msg->blob_id, false, msg->state, msg->len, 0, NULL,
				   vbdev_lvol_resv_write_done, msg);
	if (rc != 0) {
		vbdev_lvol_resv_write_done(msg, rc);
		return;
	}
	vbdev_lvol_resv_kick(store);
}

void
vbdev_lvol_resv_lvol_write(struct spdk_lvol *lvol, const void *state, size_t len,
			   vbdev_lvol_resv_lvol_done cb_fn, void *cb_arg)
{
	struct vbdev_lvol_resv_store *store = vbdev_lvol_resv_store_of(lvol->lvol_store);
	struct vbdev_lvol_resv_write_msg *msg;

	if (store == NULL) {
		cb_fn(cb_arg, -ENODEV);
		return;
	}
	if (!vbdev_lvol_resv_has_slot(store, lvol) || len > VBDEV_LVOL_RESV_STATE_MAX) {
		cb_fn(cb_arg, -EINVAL);
		return;
	}
	msg = calloc(1, sizeof(*msg) + len);
	if (msg == NULL) {
		cb_fn(cb_arg, -ENOMEM);
		return;
	}
	msg->lvs = lvol->lvol_store;
	msg->blob_id = lvol->blob_id;
	msg->thread = spdk_get_thread();
	msg->cb_fn = cb_fn;
	msg->cb_arg = cb_arg;
	msg->len = len;
	if (len > 0) {
		memcpy(msg->state, state, len);
	}
	if (store->thread != spdk_get_thread()) {
		spdk_thread_send_msg(store->thread, vbdev_lvol_resv_write_msg, msg);
	} else {
		vbdev_lvol_resv_write_msg(msg);
	}
}

/* ---- activation ---- */

static void
vbdev_lvol_resv_act_slot_done(void *cb_arg, int rc)
{
	struct vbdev_lvol_resv_act *act = cb_arg;

	if (rc != 0 && act->rc == 0) {
		act->rc = rc;
	}
}

static void
vbdev_lvol_resv_act_done(void *cb_arg, int rc)
{
	struct vbdev_lvol_resv_act *act = cb_arg;
	struct vbdev_lvol_resv_store *store = act->store;

	if (rc == 0 && act->rc != 0) {
		rc = act->rc;
	}
	if (vbdev_lvol_resv_store_usable(store)) {
		store->activating = false;
		if (rc == 0) {
			SPDK_NOTICELOG("Lvolstore %s: reservations are kept in the reservation lvol\n",
				       store->lvol->lvol_store->name);
			vbdev_lvol_resv_poll_start(store);
		}
	}
	act->cb_fn(act->cb_arg, rc);
	free(act);
}

void
vbdev_lvol_resv_lvol_activate(struct spdk_lvol_store *lvs, vbdev_lvol_resv_lvol_done cb_fn,
			      void *cb_arg)
{
	struct vbdev_lvol_resv_store *store = vbdev_lvol_resv_store_of(lvs);
	struct vbdev_lvol_resv_act *act;
	struct spdk_lvol *lvol;
	int rc = 0;

	if (store == NULL) {
		cb_fn(cb_arg, -ENODEV);
		return;
	}
	assert(store->thread == spdk_get_thread());
	if (store->active || store->activating) {
		cb_fn(cb_arg, -EEXIST);
		return;
	}
	if (!lvs->leader) {
		cb_fn(cb_arg, -EPERM);
		return;
	}
	act = calloc(1, sizeof(*act));
	if (act == NULL) {
		cb_fn(cb_arg, -ENOMEM);
		return;
	}
	act->store = store;
	act->cb_fn = cb_fn;
	act->cb_arg = cb_arg;
	/* From now on the leader's reservation commands write slots too, in the same queue:
	 * one queued after an lvol's activation write overwrites it with the newer state,
	 * and the activation write of an lvol takes the state held when it runs */
	store->activating = true;
	TAILQ_FOREACH(lvol, &lvs->lvols, link) {
		if (!vbdev_lvol_resv_has_slot(store, lvol)) {
			if (lvol != store->lvol && lvol->map_id == 0) {
				SPDK_ERRLOG("Lvolstore %s: lvol %s has map id 0 and no slot\n", lvs->name,
					    lvol->unique_id);
			}
			continue;
		}
		rc = vbdev_lvol_resv_queue(store, lvol->blob_id, true, NULL, 0, 0, act,
					   vbdev_lvol_resv_act_slot_done, act);
		if (rc != 0) {
			act->rc = rc;
			break;
		}
	}
	/* Block 0 with ACTIVE, only if every slot was written */
	rc = vbdev_lvol_resv_queue(store, 0, false, NULL, 0, VBDEV_LVOL_RESV_HDR_ACTIVE, act,
				   vbdev_lvol_resv_act_done, act);
	if (rc != 0) {
		/* The slot writes already queued report into act; this answer goes now */
		store->activating = false;
		act->cb_fn(act->cb_arg, rc);
		act->cb_fn = vbdev_lvol_resv_lvol_done_ignore;
	}
	vbdev_lvol_resv_kick(store);
}

/* ---- polls and loads of the other nodes ---- */

struct vbdev_lvol_resv_rd {
	struct vbdev_lvol_resv_store	*store;
	/* Every slot (load) or only the changed ones (poll) */
	bool				all;
	/* A load needs ACTIVE; it answers -EAGAIN otherwise */
	bool				need_active;
	spdk_blob_id			*blobs;
	uint32_t			count;
	uint32_t			next;
	uint64_t			gen;
	/* The counters this read applies; they become the seen ones if it succeeds */
	uint8_t				counters[VBDEV_LVOL_RESV_GROUPS];
	/* When block 0 was read: the start of the lease a good poll gives */
	uint64_t			start_tsc;
	int				rc;
	vbdev_lvol_resv_lvol_done	cb_fn;
	void				*cb_arg;
};

static void vbdev_lvol_resv_rd_next(struct vbdev_lvol_resv_rd *rd);

static void
vbdev_lvol_resv_rd_finish(struct vbdev_lvol_resv_rd *rd, int rc)
{
	struct vbdev_lvol_resv_store *store = rd->store;

	if (rc == 0 && rd->rc != 0) {
		rc = rd->rc;
	}
	if (vbdev_lvol_resv_store_usable(store)) {
		store->busy = false;
		if (rc == 0 && rd->gen != 0) {
			/* Every changed slot applied: this generation and these counters are
			 * seen, and the state held is good for another lease */
			store->seen_gen = rd->gen;
			memcpy(store->seen_counters, rd->counters, sizeof(store->seen_counters));
			store->have_seen = true;
			__atomic_store_n(&store->lvol->lvol_store->resv_lease_tsc, rd->start_tsc,
					 __ATOMIC_RELEASE);
		}
		if (rc == 0 && rd->all && rd->gen != 0) {
			store->active = true;
			vbdev_lvol_resv_poll_start(store);
		}
		vbdev_lvol_resv_kick(store);
	}
	if (rd->cb_fn != NULL) {
		rd->cb_fn(rd->cb_arg, rc);
	}
	free(rd->blobs);
	free(rd);
}

static void
vbdev_lvol_resv_rd_slot_read(void *cb_arg, int bserrno)
{
	struct vbdev_lvol_resv_rd *rd = cb_arg;
	struct vbdev_lvol_resv_store *store = rd->store;
	struct spdk_lvol *lvol;
	const void *state;
	size_t len;
	uint64_t gen;
	int rc;

	if (!vbdev_lvol_resv_io_end(store)) {
		rd->store = NULL;
		vbdev_lvol_resv_rd_finish(rd, -ENODEV);
		return;
	}
	lvol = vbdev_lvol_resv_by_blob(store, rd->blobs[rd->next - 1]);
	if (bserrno != 0) {
		rd->rc = bserrno;
	} else if (lvol != NULL) {
		rc = vbdev_lvol_resv_slot_check(store->io_slot, lvol->map_id, &lvol->uuid, &state,
						&len, &gen);
		if (rc == 0) {
			rc = vbdev_lvol_resv_cache_apply(lvol, state, len);
			if (rc < 0) {
				SPDK_ERRLOG("Lvolstore %s: the reservation state of lvol %s cannot be "
					    "applied: %s\n", lvol->lvol_store->name, lvol->unique_id,
					    spdk_strerror(-rc));
				rd->rc = rc;
			}
		} else if (rc != -ENOENT) {
			/* Torn or unknown: keep the state held, read it again next poll */
			SPDK_ERRLOG("Lvolstore %s: the reservation slot of lvol %s cannot be read: %s\n",
				    lvol->lvol_store->name, lvol->unique_id, spdk_strerror(-rc));
			rd->rc = rc;
		}
	}
	vbdev_lvol_resv_rd_next(rd);
}

static void
vbdev_lvol_resv_rd_next(struct vbdev_lvol_resv_rd *rd)
{
	struct vbdev_lvol_resv_store *store = rd->store;
	struct spdk_lvol *lvol;

	while (rd->next < rd->count) {
		lvol = vbdev_lvol_resv_by_blob(store, rd->blobs[rd->next++]);
		if (lvol == NULL) {
			continue;
		}
		vbdev_lvol_resv_io_start(store);
		spdk_blob_io_read(store->lvol->blob, store->ch, store->io_slot,
				  (uint64_t)lvol->map_id * store->block_units, store->block_units,
				  vbdev_lvol_resv_rd_slot_read, rd);
		return;
	}
	vbdev_lvol_resv_rd_finish(rd, 0);
}

static void
vbdev_lvol_resv_rd_hdr_read(void *cb_arg, int bserrno)
{
	struct vbdev_lvol_resv_rd *rd = cb_arg;
	struct vbdev_lvol_resv_store *store = rd->store;
	struct spdk_lvol_store *lvs;
	struct spdk_lvol *lvol;
	uint32_t n = 0;
	int rc;

	if (!vbdev_lvol_resv_io_end(store)) {
		rd->store = NULL;
		vbdev_lvol_resv_rd_finish(rd, -ENODEV);
		return;
	}
	lvs = store->lvol->lvol_store;
	rc = bserrno != 0 ? bserrno : vbdev_lvol_resv_hdr_check(store->io_hdr, &lvs->uuid);
	if (rc != 0) {
		/* Keep the state held; the next poll reads block 0 again */
		vbdev_lvol_resv_rd_finish(rd, rc);
		return;
	}
	if (!(store->io_hdr->flags & VBDEV_LVOL_RESV_HDR_ACTIVE)) {
		vbdev_lvol_resv_rd_finish(rd, rd->need_active ? -EAGAIN : 0);
		return;
	}
	rd->gen = store->io_hdr->global_gen;
	memcpy(rd->counters, store->io_hdr->counters, sizeof(rd->counters));
	if (!rd->all && store->have_seen && rd->gen == store->seen_gen) {
		vbdev_lvol_resv_rd_finish(rd, 0);
		return;
	}
	/* Only the groups whose counter moved, unless this node lost track: it never
	 * saw block 0, block 0 was rebuilt (its generation went back), or 256 writes or
	 * more could have wrapped a counter to its old value */
	if (!store->have_seen || rd->gen < store->seen_gen ||
	    rd->gen - store->seen_gen >= VBDEV_LVOL_RESV_COUNTER_WRAP) {
		rd->all = true;
	}
	/* The newest block 0: a leader this node becomes starts from it */
	memcpy(store->hdr, store->io_hdr, sizeof(*store->hdr));
	TAILQ_FOREACH(lvol, &lvs->lvols, link) {
		n++;
	}
	rd->blobs = calloc(n > 0 ? n : 1, sizeof(*rd->blobs));
	n = 0;
	TAILQ_FOREACH(lvol, &lvs->lvols, link) {
		if (rd->blobs == NULL) {
			break;
		}
		if (vbdev_lvol_resv_has_slot(store, lvol) &&
		    (rd->all || vbdev_lvol_resv_hdr_counter(store->hdr, lvol->map_id) !=
		     store->seen_counters[lvol->map_id / VBDEV_LVOL_RESV_MAP_IDS_PER_GROUP])) {
			rd->blobs[n++] = lvol->blob_id;
		}
	}
	if (rd->blobs == NULL) {
		vbdev_lvol_resv_rd_finish(rd, -ENOMEM);
		return;
	}
	rd->count = n;
	vbdev_lvol_resv_rd_next(rd);
}

static void
vbdev_lvol_resv_rd_start(struct vbdev_lvol_resv_store *store, bool all, bool need_active,
			 vbdev_lvol_resv_lvol_done cb_fn, void *cb_arg)
{
	struct vbdev_lvol_resv_rd *rd = calloc(1, sizeof(*rd));

	if (rd == NULL) {
		if (cb_fn != NULL) {
			cb_fn(cb_arg, -ENOMEM);
		}
		return;
	}
	rd->store = store;
	rd->all = all;
	rd->need_active = need_active;
	rd->cb_fn = cb_fn;
	rd->cb_arg = cb_arg;
	rd->start_tsc = spdk_get_ticks();
	store->busy = true;
	vbdev_lvol_resv_io_start(store);
	spdk_blob_io_read(store->lvol->blob, store->ch, store->io_hdr, 0, store->block_units,
			  vbdev_lvol_resv_rd_hdr_read, rd);
}

static int
vbdev_lvol_resv_poll(void *arg)
{
	struct vbdev_lvol_resv_store *store = arg;

	/* The leader writes; it reads nothing back */
	if (store->busy || store->detached || store->lvol->lvol_store->leader) {
		return SPDK_POLLER_IDLE;
	}
	vbdev_lvol_resv_rd_start(store, false, false, NULL, NULL);
	return SPDK_POLLER_BUSY;
}

static void
vbdev_lvol_resv_poll_start(struct vbdev_lvol_resv_store *store)
{
	/* From now on IO this node redirects needs a lease (vbdev_lvol.c) */
	__atomic_store_n(&store->lvol->lvol_store->resv_lease, true, __ATOMIC_RELEASE);
	store->polling = true;
	if (store->poller == NULL) {
		store->poller = SPDK_POLLER_REGISTER(vbdev_lvol_resv_poll, store,
						     VBDEV_LVOL_RESV_POLL_US);
	}
}

void
vbdev_lvol_resv_lvol_done_ignore(void *cb_arg, int rc)
{
}

void
vbdev_lvol_resv_lvol_start_poller(struct spdk_lvol_store *lvs, vbdev_lvol_resv_lvol_done cb_fn,
				  void *cb_arg)
{
	struct vbdev_lvol_resv_store *store = vbdev_lvol_resv_store_of(lvs);

	if (store == NULL) {
		cb_fn(cb_arg, -ENODEV);
		return;
	}
	assert(store->thread == spdk_get_thread());
	if (store->polling) {
		cb_fn(cb_arg, -EEXIST);
		return;
	}
	if (lvs->leader) {
		/* The leader polls from its activation on */
		cb_fn(cb_arg, -EPERM);
		return;
	}
	if (store->busy) {
		cb_fn(cb_arg, -EBUSY);
		return;
	}
	/* Every slot into memory, then the poller */
	vbdev_lvol_resv_rd_start(store, true, true, cb_fn, cb_arg);
}

static void
vbdev_lvol_resv_load_msg(void *arg)
{
	struct spdk_lvol_store *lvs = arg;
	struct vbdev_lvol_resv_store *store = vbdev_lvol_resv_store_of(lvs);

	if (store == NULL || store->polling) {
		return;
	}
	if (store->busy) {
		/* A write or a read of block 0 runs: try again shortly */
		spdk_thread_send_msg(store->thread, vbdev_lvol_resv_load_msg, lvs);
		return;
	}
	vbdev_lvol_resv_rd_start(store, true, false, NULL, NULL);
}

void
vbdev_lvol_resv_lvol_load(struct spdk_lvol_store *lvs)
{
	struct vbdev_lvol_resv_store *store = vbdev_lvol_resv_store_of(lvs);

	if (store == NULL) {
		return;
	}
	if (store->thread != spdk_get_thread()) {
		spdk_thread_send_msg(store->thread, vbdev_lvol_resv_load_msg, lvs);
	} else {
		vbdev_lvol_resv_load_msg(lvs);
	}
}

/* ---- the slot read after a forwarded command ---- */

struct vbdev_lvol_resv_one {
	struct vbdev_lvol_resv_store	*store;
	spdk_blob_id			blob_id;
	struct vbdev_lvol_resv_slot	*slot;
	vbdev_lvol_resv_lvol_done	cb_fn;
	void				*cb_arg;
};

static void
vbdev_lvol_resv_one_read(void *cb_arg, int bserrno)
{
	struct vbdev_lvol_resv_one *one = cb_arg;
	struct spdk_lvol *lvol = NULL;
	const void *state;
	size_t len;
	uint64_t gen;
	int rc = bserrno;

	if (!vbdev_lvol_resv_io_end(one->store)) {
		rc = -ENODEV;
	} else if (rc == 0) {
		lvol = vbdev_lvol_resv_by_blob(one->store, one->blob_id);
		if (lvol == NULL) {
			rc = -ENODEV;
		} else {
			rc = vbdev_lvol_resv_slot_check(one->slot, lvol->map_id, &lvol->uuid, &state,
							&len, &gen);
			if (rc == 0) {
				rc = vbdev_lvol_resv_cache_apply(lvol, state, len);
				rc = rc > 0 ? 0 : rc;
			} else if (rc == -ENOENT) {
				/* The leader holds no state for it */
				rc = 0;
			}
		}
	}
	one->cb_fn(one->cb_arg, rc);
	spdk_dma_free(one->slot);
	free(one);
}

void
vbdev_lvol_resv_lvol_read_into_cache(struct spdk_lvol *lvol, vbdev_lvol_resv_lvol_done cb_fn,
				     void *cb_arg)
{
	struct vbdev_lvol_resv_store *store = vbdev_lvol_resv_store_of(lvol->lvol_store);
	struct vbdev_lvol_resv_one *one;

	if (store == NULL || !vbdev_lvol_resv_has_slot(store, lvol)) {
		cb_fn(cb_arg, -ENODEV);
		return;
	}
	assert(store->thread == spdk_get_thread());
	one = calloc(1, sizeof(*one));
	if (one != NULL) {
		one->slot = spdk_dma_zmalloc(sizeof(*one->slot), VBDEV_LVOL_RESV_BLOCK, NULL);
	}
	if (one == NULL || one->slot == NULL) {
		free(one);
		cb_fn(cb_arg, -ENOMEM);
		return;
	}
	one->store = store;
	one->blob_id = lvol->blob_id;
	one->cb_fn = cb_fn;
	one->cb_arg = cb_arg;
	vbdev_lvol_resv_io_start(store);
	spdk_blob_io_read(store->lvol->blob, store->ch, one->slot,
			  (uint64_t)lvol->map_id * store->block_units, store->block_units,
			  vbdev_lvol_resv_one_read, one);
}

/* ---- bdev_lvol_resv_get_status and bdev_lvol_resv_get_slot ---- */

void
vbdev_lvol_resv_lvol_status_json(struct spdk_lvol_store *lvs, struct spdk_json_write_ctx *w)
{
	struct vbdev_lvol_resv_store *store = vbdev_lvol_resv_store_of(lvs);
	struct vbdev_lvol_resv_wr *wr;
	uint64_t now = spdk_get_ticks(), hz = spdk_get_ticks_hz();
	uint32_t queued = 0;

	spdk_json_write_object_begin(w);
	spdk_json_write_named_string(w, "lvs_name", lvs->name);
	spdk_json_write_named_bool(w, "attached", store != NULL);
	if (store != NULL) {
		TAILQ_FOREACH(wr, &store->writes, link) {
			queued++;
		}
		spdk_json_write_named_string(w, "name", store->lvol->unique_id);
		spdk_json_write_named_string(w, "uuid", store->lvol->uuid_str);
		spdk_json_write_named_uint64(w, "blob_id", store->lvol->blob_id);
		spdk_json_write_named_string(w, "role", lvs->leader ? "writer" : "poller");
		spdk_json_write_named_bool(w, "active", store->active);
		spdk_json_write_named_bool(w, "activating", store->activating);
		spdk_json_write_named_bool(w, "polling", store->polling);
		spdk_json_write_named_uint64(w, "global_gen", store->hdr->global_gen);
		spdk_json_write_named_uint64(w, "seen_gen", store->seen_gen);
		spdk_json_write_named_uint32(w, "queued_writes", queued);
		spdk_json_write_named_bool(w, "busy", store->busy);
		if (lvs->resv_lease) {
			spdk_json_write_named_uint64(w, "last_good_poll_ms",
						     (now - lvs->resv_lease_tsc) * 1000 / hz);
			spdk_json_write_named_bool(w, "lease_valid",
						   !vbdev_lvol_resv_lvol_lease_expired(lvs));
		}
	}
	spdk_json_write_object_end(w);
}

struct vbdev_lvol_resv_slot_rd {
	struct vbdev_lvol_resv_store	*store;
	struct vbdev_lvol_resv_slot	*slot;
	vbdev_lvol_resv_slot_cb		cb_fn;
	void				*cb_arg;
};

static void
vbdev_lvol_resv_slot_rd_done(void *cb_arg, int bserrno)
{
	struct vbdev_lvol_resv_slot_rd *rd = cb_arg;
	int rc = bserrno;

	if (!vbdev_lvol_resv_io_end(rd->store)) {
		rc = -ENODEV;
	}
	rd->cb_fn(rd->cb_arg, rc, rc == 0 ? rd->slot : NULL);
	spdk_dma_free(rd->slot);
	free(rd);
}

void
vbdev_lvol_resv_lvol_read_slot(struct spdk_lvol *lvol, vbdev_lvol_resv_slot_cb cb_fn, void *cb_arg)
{
	struct vbdev_lvol_resv_store *store = vbdev_lvol_resv_store_of(lvol->lvol_store);
	struct vbdev_lvol_resv_slot_rd *rd;

	if (store == NULL || !vbdev_lvol_resv_has_slot(store, lvol)) {
		cb_fn(cb_arg, -ENODEV, NULL);
		return;
	}
	assert(store->thread == spdk_get_thread());
	rd = calloc(1, sizeof(*rd));
	if (rd != NULL) {
		rd->slot = spdk_dma_zmalloc(sizeof(*rd->slot), VBDEV_LVOL_RESV_BLOCK, NULL);
	}
	if (rd == NULL || rd->slot == NULL) {
		free(rd);
		cb_fn(cb_arg, -ENOMEM, NULL);
		return;
	}
	rd->store = store;
	rd->cb_fn = cb_fn;
	rd->cb_arg = cb_arg;
	vbdev_lvol_resv_io_start(store);
	spdk_blob_io_read(store->lvol->blob, store->ch, rd->slot,
			  (uint64_t)lvol->map_id * store->block_units, store->block_units,
			  vbdev_lvol_resv_slot_rd_done, rd);
}
