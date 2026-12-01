/*   SPDX-License-Identifier: BSD-3-Clause
 *   Copyright (C) 2026 simplyblock GmbH.
 *   All rights reserved.
 */

/*
 * The reservation lvol: one thick lvol per lvolstore that holds the NVMe-oF
 * reservation state of every lvol of the lvolstore, in a 4 KiB slot at offset
 * map id x 4 KiB. Map id 0 is never given to a user lvol, so block 0 is a header
 * with one change counter per group of slots, which tells non-leaders which slots
 * changed since they last looked.
 *
 * Only the leader writes it. Every node reads it from the blobstore directly,
 * never through the lvol bdev, so a read on a non-leader is neither redirected to
 * the leader nor a trigger for a takeover.
 *
 * Setup, the same on an existing and on a new cluster:
 *   1. bdev_lvol_resv_create     on the leader: creates the lvol, writes block 0
 *   2. bdev_lvol_resv_register   on every other node: opens it
 *   3. bdev_lvol_resv_activate   on the leader: writes the state held in memory
 *   4. bdev_lvol_resv_start_poller on every other node
 * After that the lvol is found on examine by its xattr marker.
 */

#ifndef SPDK_VBDEV_LVOL_RESV_LVOL_H
#define SPDK_VBDEV_LVOL_RESV_LVOL_H

#include "spdk/stdinc.h"
#include "spdk/assert.h"
#include "spdk/uuid.h"
#include "spdk/lvol.h"

#define VBDEV_LVOL_RESV_LVOL_NAME	"nvmf_resv"
#define VBDEV_LVOL_RESV_LVOL_XATTR	"nvmf_resv_lvol"
#define VBDEV_LVOL_RESV_LVOL_VERSION	1

#define VBDEV_LVOL_RESV_BLOCK		4096
/* Map ids are 16 bits: a slot for every one of them */
#define VBDEV_LVOL_RESV_SLOTS		65536
#define VBDEV_LVOL_RESV_LVOL_SIZE	((uint64_t)VBDEV_LVOL_RESV_SLOTS * VBDEV_LVOL_RESV_BLOCK)

#define VBDEV_LVOL_RESV_HDR_MAGIC	0x56534552	/* "RESV" */
#define VBDEV_LVOL_RESV_SLOT_MAGIC	0x544f4c53	/* "SLOT" */

/* Block 0 flags */
#define VBDEV_LVOL_RESV_HDR_ACTIVE	0x1

/*
 * One 8-bit change counter per group of 32 map ids, increased (and wrapping) on every
 * write of a slot of the group. A non-leader keeps the counters of its last good poll
 * and reads the groups whose counter differs. Fewer than 256 writes since that poll
 * (global_gen tells) cannot wrap a counter back to its old value; after more it reads
 * every slot once.
 */
#define VBDEV_LVOL_RESV_GROUPS		2048
#define VBDEV_LVOL_RESV_MAP_IDS_PER_GROUP	(VBDEV_LVOL_RESV_SLOTS / VBDEV_LVOL_RESV_GROUPS)
#define VBDEV_LVOL_RESV_COUNTER_WRAP	256

/* The NVMe-oF target's encoding: 32 bytes + 32 bytes per registrant, at most 64 */
#define VBDEV_LVOL_RESV_STATE_MAX	2080

/* Block 0 */
struct vbdev_lvol_resv_hdr {
	uint32_t	magic;
	uint16_t	version;
	uint16_t	flags;
	/* Increased on every write that sets a bit */
	uint64_t	global_gen;
	/* The lvolstore the lvol belongs to */
	uint8_t		lvs_uuid[16];
	uint8_t		counters[VBDEV_LVOL_RESV_GROUPS];
	uint8_t		reserved[VBDEV_LVOL_RESV_BLOCK - 32 - VBDEV_LVOL_RESV_GROUPS - 4];
	/* CRC32C of everything before it */
	uint32_t	crc;
};
SPDK_STATIC_ASSERT(sizeof(struct vbdev_lvol_resv_hdr) == VBDEV_LVOL_RESV_BLOCK, "header size");

/* The slot of one lvol */
struct vbdev_lvol_resv_slot {
	uint32_t	magic;
	uint16_t	version;
	/* Bytes of state that follow, 0 = no reservation state */
	uint16_t	state_len;
	/* Increased on every write of this slot */
	uint64_t	slot_gen;
	/* Must equal the slot's position */
	uint32_t	map_id;
	uint32_t	reserved0;
	/* The lvol that owns the slot: a mismatch means the slot is an old lvol's */
	uint8_t		lvol_uuid[16];
	uint8_t		state[VBDEV_LVOL_RESV_STATE_MAX];
	uint8_t		reserved[VBDEV_LVOL_RESV_BLOCK - 40 - VBDEV_LVOL_RESV_STATE_MAX - 4];
	uint32_t	crc;
};
SPDK_STATIC_ASSERT(sizeof(struct vbdev_lvol_resv_slot) == VBDEV_LVOL_RESV_BLOCK, "slot size");

/* Block 0 for the lvolstore lvs_uuid, all counters 0 */
void vbdev_lvol_resv_hdr_init(struct vbdev_lvol_resv_hdr *hdr, const struct spdk_uuid *lvs_uuid,
			      uint64_t global_gen, uint16_t flags);
/* Increases the change counter of map_id's group */
void vbdev_lvol_resv_hdr_bump(struct vbdev_lvol_resv_hdr *hdr, uint16_t map_id);
uint8_t vbdev_lvol_resv_hdr_counter(const struct vbdev_lvol_resv_hdr *hdr, uint16_t map_id);
/* Computes the CRC; call after the last change, before the write */
void vbdev_lvol_resv_hdr_seal(struct vbdev_lvol_resv_hdr *hdr);
/*
 * Checks a block 0 that was read.
 * Returns 0, -EILSEQ if it is torn or never written (magic or CRC), -ENOTSUP for a
 * version this code does not know, -EXDEV if it belongs to another lvolstore.
 */
int vbdev_lvol_resv_hdr_check(const struct vbdev_lvol_resv_hdr *hdr,
			      const struct spdk_uuid *lvs_uuid);

/*
 * Fills and seals a slot. len 0 writes an empty slot.
 * Returns 0, or -EINVAL if len is larger than VBDEV_LVOL_RESV_STATE_MAX.
 */
int vbdev_lvol_resv_slot_encode(struct vbdev_lvol_resv_slot *slot, uint16_t map_id,
				const struct spdk_uuid *lvol_uuid, uint64_t slot_gen,
				const void *state, size_t len);
/*
 * Checks a slot that was read for the lvol (map_id, lvol_uuid).
 * Returns 0 with the state and its generation, -ENOENT if the slot holds no state
 * for this lvol (never written, empty, or an old lvol's), -EILSEQ if it is torn,
 * -ENOTSUP for an unknown version, -EINVAL if it sits at the wrong map id.
 */
int vbdev_lvol_resv_slot_check(const struct vbdev_lvol_resv_slot *slot, uint16_t map_id,
			       const struct spdk_uuid *lvol_uuid, const void **state,
			       size_t *len, uint64_t *slot_gen);

/* Whether lvol is the reservation lvol of its lvolstore (its xattr marker) */
bool vbdev_lvol_resv_lvol_is_marked(struct spdk_lvol *lvol);

/* The reservation lvol attached to lvs, or NULL */
struct spdk_lvol *vbdev_lvol_resv_lvol_get(struct spdk_lvol_store *lvs);

/*
 * Attaches the reservation lvol found on examine. Runs on the lvolstore's thread.
 * Returns 0, -EEXIST if the lvolstore already has one, -ENOMEM.
 */
int vbdev_lvol_resv_lvol_attach(struct spdk_lvol *lvol);

typedef void (*vbdev_lvol_resv_lvol_done)(void *cb_arg, int rc);

/*
 * Detaches it before the reservation lvol closes (its bdev's destruct: lvolstore
 * delete or unload, shutdown, hot removal). cb_fn, if any, runs once no IO of the
 * store is in flight and the store is freed: only then may the lvol close.
 */
struct lvol_store_bdev;
void vbdev_lvol_resv_lvol_detach(struct lvol_store_bdev *lvs_bdev, vbdev_lvol_resv_lvol_done cb_fn,
				 void *cb_arg);

/* Whether lvol is the attached reservation lvol of its lvolstore */
bool vbdev_lvol_resv_lvol_is_attached(struct spdk_lvol *lvol);

/* At shutdown: gives the claim on the reservation lvol's bdev back, so the bdev layer
 * unregisters it in its normal order */
void vbdev_lvol_resv_lvol_unclaim(struct spdk_lvol_store *lvs);

/* How often a non-leader reads block 0 */
#define VBDEV_LVOL_RESV_POLL_US			(100 * 1000)
/* How long the leader holds the answer to a command that takes access away: every
 * other node polled the new state before the host hears it */
#define VBDEV_LVOL_RESV_REMOVAL_WAIT_US		(VBDEV_LVOL_RESV_POLL_US + 50 * 1000)

typedef void (*vbdev_lvol_resv_lvol_cb)(void *cb_arg, struct spdk_lvol *lvol, int rc);

/*
 * bdev_lvol_resv_create: on the leader, creates the reservation lvol and writes
 * block 0 (not active). -EPERM on a non-leader, -EEXIST (with the existing lvol)
 * if the lvolstore already has one.
 */
void vbdev_lvol_resv_lvol_create(struct spdk_lvol_store *lvs, vbdev_lvol_resv_lvol_cb cb_fn,
				 void *cb_arg);

/*
 * bdev_lvol_resv_register: on a non-leader, opens the reservation lvol the leader
 * created and checks its block 0. -EEXIST (with the lvol) if already attached.
 */
void vbdev_lvol_resv_lvol_register(struct spdk_lvol_store *lvs, const char *uuid,
				   uint64_t blob_id, vbdev_lvol_resv_lvol_cb cb_fn, void *cb_arg);

void vbdev_lvol_resv_lvol_done_ignore(void *cb_arg, int rc);

/* The leader writes reservation state to slots, not the xattr: block 0 is ACTIVE, or
 * bdev_lvol_resv_activate runs */
bool vbdev_lvol_resv_lvol_writes_slots(struct spdk_lvol_store *lvs);

/* Every slot was loaded and block 0 is polled: a forwarded command's result is read
 * from the slot, not fetched over the hub */
bool vbdev_lvol_resv_lvol_polling(struct spdk_lvol_store *lvs);

/*
 * The leader: writes lvol's slot, then block 0 with its bit set and global_gen
 * increased, in the lvolstore's write queue. Completes on the calling thread once
 * both are on storage.
 */
void vbdev_lvol_resv_lvol_write(struct spdk_lvol *lvol, const void *state, size_t len,
				vbdev_lvol_resv_lvol_done cb_fn, void *cb_arg);

/*
 * bdev_lvol_resv_activate, on the leader's lvolstore thread: writes every lvol's state
 * held in memory to its slot, then block 0 with ACTIVE, and starts the poller (which
 * reads only while this node is not the leader). -EEXIST if already active.
 */
void vbdev_lvol_resv_lvol_activate(struct spdk_lvol_store *lvs, vbdev_lvol_resv_lvol_done cb_fn,
				   void *cb_arg);

/*
 * bdev_lvol_resv_start_poller, on another node's lvolstore thread: reads every slot
 * into memory and starts the poller. -EAGAIN until the leader activated, -EEXIST if
 * it polls already.
 */
void vbdev_lvol_resv_lvol_start_poller(struct spdk_lvol_store *lvs,
				       vbdev_lvol_resv_lvol_done cb_fn, void *cb_arg);

/* After examine or a register: if block 0 is ACTIVE, loads every slot and polls */
void vbdev_lvol_resv_lvol_load(struct spdk_lvol_store *lvs);

/*
 * The lease of a non-leader that polls: it trusts the state it holds for
 * VBDEV_LVOL_RESV_LEASE_US after its last good poll started (the read of block 0 was
 * submitted). Not longer than the removal wait: by the time the leader answers a
 * removal, every other node either read it or stopped trusting its state. Kept on
 * the lvolstore (resv_lease, resv_lease_tsc) so the IO path reads it without a lookup.
 */
#define VBDEV_LVOL_RESV_LEASE_US	VBDEV_LVOL_RESV_REMOVAL_WAIT_US

/* Whether a non-leader that polls has gone longer than its lease without a good poll.
 * Safe on any thread. */
bool vbdev_lvol_resv_lvol_lease_expired(struct spdk_lvol_store *lvs);

/* After a forwarded command: reads lvol's slot into the state held in memory */
void vbdev_lvol_resv_lvol_read_into_cache(struct spdk_lvol *lvol,
		vbdev_lvol_resv_lvol_done cb_fn, void *cb_arg);

/* bdev_lvol_resv_get_status: the lvolstore's reservation lvol as this node sees it */
struct spdk_json_write_ctx;
void vbdev_lvol_resv_lvol_status_json(struct spdk_lvol_store *lvs, struct spdk_json_write_ctx *w);

/* bdev_lvol_resv_get_slot: lvol's slot as it is on storage (slot NULL on error) */
typedef void (*vbdev_lvol_resv_slot_cb)(void *cb_arg, int rc,
					const struct vbdev_lvol_resv_slot *slot);
void vbdev_lvol_resv_lvol_read_slot(struct spdk_lvol *lvol, vbdev_lvol_resv_slot_cb cb_fn,
				    void *cb_arg);

#endif /* SPDK_VBDEV_LVOL_RESV_LVOL_H */
