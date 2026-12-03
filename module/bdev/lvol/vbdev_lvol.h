/*   SPDX-License-Identifier: BSD-3-Clause
 *   Copyright (C) 2017 Intel Corporation.
 *   All rights reserved.
 *   Copyright (c) 2022-2023 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 */

#ifndef SPDK_VBDEV_LVOL_H
#define SPDK_VBDEV_LVOL_H

#include "spdk/lvol.h"
#include "spdk/bdev_module.h"
#include "spdk/blob_bdev.h"
#include "spdk/priority_class.h"

#include "spdk_internal/lvolstore.h"

struct vbdev_lvol_resv_hub;

struct lvol_store_bdev {
	struct spdk_lvol_store	*lvs;
	struct spdk_bdev	*bdev;
	struct spdk_lvs_req	*req;
	bool			removal_in_progress;

	/* Reservation state over the hub connection (vbdev_lvol.c). On the leader, the
	 * epoch that changes with every stored change. On another node, the hub channel
	 * it asks through and the poll in progress, kept apart from this struct so that
	 * a command still in flight when the lvolstore goes away does not reach it. */
	uint32_t		resv_epoch;
	struct vbdev_lvol_resv_hub	*resv_hub;
	/* The lvolstore is being unloaded or destroyed and its lvs may already be freed:
	 * the reservation sync and forward paths no longer touch it, nor make a new hub */
	bool			resv_detached;

	TAILQ_ENTRY(lvol_store_bdev)	lvol_stores;
};

struct lvol_bdev {
	struct spdk_bdev	bdev;
	struct spdk_lvol	*lvol;
	struct lvol_store_bdev	*lvs_bdev;
};

int vbdev_lvs_create(const char *base_bdev_name, const char *name, uint32_t cluster_sz,
		     enum lvs_clear_method clear_method, uint32_t num_md_pages_per_cluster_ratio,
		     spdk_lvs_op_with_handle_complete cb_fn, void *cb_arg);
int vbdev_lvs_create_ext(const char *base_bdev_name, const char *name, uint32_t cluster_sz,
			 enum lvs_clear_method clear_method, uint32_t num_md_pages_per_cluster_ratio,
			 bool md_journal, spdk_lvs_op_with_handle_complete cb_fn, void *cb_arg);
void vbdev_lvs_destruct(struct spdk_lvol_store *lvs, spdk_lvs_op_complete cb_fn, void *cb_arg);
void vbdev_lvs_unload(struct spdk_lvol_store *lvs, spdk_lvs_op_complete cb_fn, void *cb_arg);

int vbdev_lvol_create(struct spdk_lvol_store *lvs, const char *name, uint64_t sz,
		      bool thin_provisioned, enum lvol_clear_method clear_method,
			  int8_t lvol_priority_class, uint8_t geometry,
		      spdk_lvol_op_with_handle_complete cb_fn,
		      void *cb_arg);

int vbdev_lvol_create_hublvol(struct spdk_lvol_store *lvs, const char *name, spdk_lvol_op_with_handle_complete cb_fn, void *cb_arg);
int vbdev_lvol_register(struct spdk_lvol_store *lvs, const char *name, const char *registered_uuid, 
			  uint64_t blobid, bool thin_provision, enum lvol_clear_method clear_method, 
			  int8_t lvol_priority_class, spdk_lvol_op_with_handle_complete cb_fn, void *cb_arg);

int vbdev_lvs_dump(struct spdk_lvol_store *lvs, const char *file,
		      spdk_lvol_op_with_handle_complete cb_fn,
		      void *cb_arg);			  

void vbdev_lvol_create_snapshot(struct spdk_lvol *lvol, const char *snapshot_name,
				spdk_lvol_op_with_handle_complete cb_fn, void *cb_arg);

/* --- consistency-group snapshots ------------------------------------------
 * One crash-consistent snapshot per member volume, all members of one LVS.
 * IO is group-frozen on EVERY member blob before the first snapshot and
 * unfrozen after the last, so the set of snapshots represents one point in
 * time across the whole group. On any mid-sequence failure the machine
 * FIRST unfreezes every member (host IO must never stay parked because a
 * snapshot failed) and THEN deletes the snapshots already taken.
 */
struct vbdev_lvol_group_snap_entry {
	struct spdk_lvol	*lvol;		/* in: member volume */
	char			*snapshot_name;	/* in: name for its snapshot */
	struct spdk_lvol	*snap;		/* out: created snapshot (NULL on failure) */
};

typedef void (*vbdev_lvol_group_snapshot_complete)(void *cb_arg,
		struct vbdev_lvol_group_snap_entry *entries, uint32_t count,
		int lvolerrno);

void vbdev_lvol_create_snapshot_group(struct vbdev_lvol_group_snap_entry *entries,
				      uint32_t count,
				      vbdev_lvol_group_snapshot_complete cb_fn,
				      void *cb_arg);
void
vbdev_lvol_update_snapshot_clone(struct spdk_lvol *lvol, struct spdk_lvol *origlvol,
			   bool clone, spdk_lvol_op_with_handle_complete cb_fn, void *cb_arg);

void vbdev_lvol_create_clone(struct spdk_lvol *lvol, const char *clone_name,
			     spdk_lvol_op_with_handle_complete cb_fn, void *cb_arg);
void vbdev_lvol_create_bdev_clone(const char *esnap_uuid,
				  struct spdk_lvol_store *lvs, const char *clone_name,
				  spdk_lvol_op_with_handle_complete cb_fn, void *cb_arg);

/**
 * \brief Change size of lvol
 * \param lvol Handle to lvol
 * \param sz Size of lvol to change
 * \param cb_fn Completion callback
 * \param cb_arg Completion callback custom arguments
 * \return error
 */
void vbdev_lvol_resize(struct spdk_lvol *lvol, uint64_t sz, spdk_lvol_op_complete cb_fn,
		       void *cb_arg);
void vbdev_lvol_resize_register(struct spdk_lvol *lvol, uint64_t sz, spdk_lvol_op_complete cb_fn,
 					void *cb_arg);

/**
 * \brief Mark lvol as read only
 * \param lvol Handle to lvol
 * \param cb_fn Completion callback
 * \param cb_arg Completion callback custom arguments
 */
void vbdev_lvol_set_read_only(struct spdk_lvol *lvol, spdk_lvol_op_complete cb_fn, void *cb_arg);

void vbdev_lvol_rename(struct spdk_lvol *lvol, const char *new_lvol_name,
		       spdk_lvol_op_complete cb_fn, void *cb_arg);

/**
 * Destroy a logical volume
 * \param lvol Handle to lvol
 * \param cb_fn Completion callback
 * \param cb_arg Completion callback custom arguments
 */
void vbdev_lvol_destroy(struct spdk_lvol *lvol, spdk_lvol_op_complete cb_fn, void *cb_arg, bool is_async);
void vbdev_lvol_delete_hublvol(struct spdk_lvol *lvol, spdk_lvol_op_complete cb_fn, void *cb_arg);
bool lvol_delete_requests_contains(struct spdk_lvol *lvol);

/**
 * \brief Renames given lvolstore.
 *
 * \param lvs Pointer to lvolstore
 * \param new_name New name of lvs
 * \param cb_fn Completion callback
 * \param cb_arg Completion callback custom arguments
 */
void vbdev_lvs_rename(struct spdk_lvol_store *lvs, const char *new_lvs_name,
		      spdk_lvs_op_complete cb_fn, void *cb_arg);

/**
 * \brief Search for handle lvolstore
 * \param uuid_str UUID of lvolstore
 * \return Handle to spdk_lvol_store or NULL if not found.
 */
struct spdk_lvol_store *vbdev_get_lvol_store_by_uuid(const char *uuid_str);

/**
 * \brief Search for handle to lvolstore
 * \param name name of lvolstore
 * \return Handle to spdk_lvol_store or NULL if not found.
 */
struct spdk_lvol_store *vbdev_get_lvol_store_by_name(const char *name);

/**
 * \brief Search for handle to lvol_store_bdev
 * \param lvs handle to lvolstore
 * \return Handle to lvol_store_bdev or NULL if not found.
 */
struct lvol_store_bdev *vbdev_get_lvs_bdev_by_lvs(struct spdk_lvol_store *lvs);

struct spdk_lvol *vbdev_lvol_get_from_bdev(struct spdk_bdev *bdev);

/*
 * NVMe-oF reservation state kept with the lvol, in its blob's metadata on the shared
 * lvolstore, so every node serving the lvol sees the same state. The bytes are the
 * NVMe-oF target's encoding; this module stores them and does not read them.
 */

/* Callback of vbdev_lvol_resv_put(). */
typedef void (*vbdev_lvol_resv_cb)(void *cb_arg, int rc);

/* Called, on the lvolstore's thread, when an lvol bdev's stored reservation state
 * may have changed under this node. */
typedef void (*vbdev_lvol_resv_changed_cb)(struct spdk_bdev *bdev, void *ctx);

/* Whether the bdev is an lvol, and so can keep reservation state. */
bool vbdev_lvol_is_lvol_bdev(struct spdk_bdev *bdev);

/*
 * Copy the reservation state last read or written into buf.
 * Returns 0, -ENODEV if bdev is not an lvol, -ENOENT if none is stored, or
 * -ENOBUFS if *len is too small; *len is set to the stored length on success and
 * on -ENOBUFS.
 */
int vbdev_lvol_resv_get(struct spdk_bdev *bdev, void *buf, size_t *len);

/*
 * Store reservation state in the lvol's blob metadata. Only the lvol's leader
 * writes the metadata, so on any other node this fails with -EPERM. cb_fn is
 * called on the calling thread once the metadata is synced, or on failure.
 */
void vbdev_lvol_resv_put(struct spdk_bdev *bdev, const void *buf, size_t len,
			 vbdev_lvol_resv_cb cb_fn, void *cb_arg);

/* Set the function told when stored reservation state may have changed. */
void vbdev_lvol_set_resv_changed_cb(vbdev_lvol_resv_changed_cb cb_fn, void *ctx);

/*
 * The reservation state of an lvol is owned by its leader. Another node serving the
 * lvol reaches the leader over the hub connection with vendor-specific NVMe I/O
 * commands on the hublvol, CDW10 bits 15:0 naming the lvol by its map id:
 *
 *   RESV_EPOCH  no data. Completion dword 0 is the leader's reservation epoch for
 *               the lvolstore, which changes with every stored change.
 *   RESV_EXEC   host to controller: struct vbdev_lvol_resv_exec_msg. The leader
 *               executes the command as the host it names, and its status is the
 *               command's.
 *   RESV_FETCH  controller to host: the lvol's stored state. Completion dword 0
 *               is its length, 0 when none is stored.
 *
 * A node that is not the leader answers Namespace Not Ready.
 */
#define VBDEV_LVOL_HUB_OPC_RESV_EPOCH	0xC4
#define VBDEV_LVOL_HUB_OPC_RESV_EXEC	0xC5
#define VBDEV_LVOL_HUB_OPC_RESV_FETCH	0xC6
#define VBDEV_LVOL_HUB_RESV_FETCH_LEN	4096
#define VBDEV_LVOL_RESV_EXEC_MAGIC	0x58524253u	/* "SBRX" read as little-endian */
#define VBDEV_LVOL_RESV_EXEC_VERSION	1
/* How often a node that is not the leader asks for the epoch */
#define VBDEV_LVOL_RESV_SYNC_PERIOD_US	200000
/* Polls a non-leader at most skips after hub failures in a row: 50 polls, 10 s */
#define VBDEV_LVOL_RESV_SYNC_MAX_SKIP	50
/* How often the state a forwarded command left is fetched before the forward fails */
#define VBDEV_LVOL_RESV_FWD_FETCHES	3

/* A reservation command forwarded to the leader */
struct vbdev_lvol_resv_exec_msg {
	uint32_t	magic;
	uint8_t		version;
	uint8_t		opc;		/* Register, Acquire, or Release */
	uint16_t	data_len;	/* bytes of data used, at most 16 */
	uint32_t	cdw10;
	uint32_t	cdw11;
	uint8_t		hostid[16];	/* the host the command acts as */
	uint8_t		data[16];	/* the command's data structure */
	char		hostnqn[224];
};
SPDK_STATIC_ASSERT(sizeof(struct vbdev_lvol_resv_exec_msg) == 272, "exec message size");

/* Answer of an executed command: its NVMe status */
typedef void (*vbdev_lvol_resv_exec_done)(void *done_arg, uint8_t sct, uint8_t sc);

/* Called on the leader for a RESV_EXEC naming an lvol bdev. done must be called once. */
typedef void (*vbdev_lvol_resv_exec_cb)(struct spdk_bdev *bdev,
					const struct vbdev_lvol_resv_exec_msg *msg,
					vbdev_lvol_resv_exec_done done, void *done_arg, void *ctx);

/* Set the function that executes forwarded reservation commands on the leader. */
void vbdev_lvol_set_resv_exec_cb(vbdev_lvol_resv_exec_cb cb_fn, void *ctx);

/* Whether this node is the leader of the lvol, and so owns its reservation state. */
bool vbdev_lvol_resv_is_leader(struct spdk_bdev *bdev);

/*
 * Replace the lvol's reservation state with state the leader returned, if it is
 * newer than what this node holds (by the generation of its encoding), and say so
 * through the changed callback. Returns 1 when installed, 0 when it is not newer,
 * -EPERM on the leader, -EINVAL for a buffer that is not an encoding, or -ENODEV.
 */
int vbdev_lvol_resv_install(struct spdk_bdev *bdev, const void *buf, size_t len);

/* Completion of vbdev_lvol_resv_forward(): rc is 0 when the leader answered and the
 * state it left is installed here, and sct and sc are then its status. A nonzero rc
 * says nothing about whether the leader executed the command. */
typedef void (*vbdev_lvol_resv_forward_cb)(void *cb_arg, int rc, uint8_t sct, uint8_t sc);

/*
 * Send a reservation command to the lvol's leader over the hub connection, then
 * fetch the state the leader stored and install it, so the answer reaches the
 * caller with this node's state already current. cb_fn is called on the calling
 * thread. -ENOTCONN when there is no hub connection.
 */
void vbdev_lvol_resv_forward(struct spdk_bdev *bdev, const struct vbdev_lvol_resv_exec_msg *msg,
			     vbdev_lvol_resv_forward_cb cb_fn, void *cb_arg);

int vbdev_lvol_esnap_dev_create(void *bs_ctx, void *blob_ctx, struct spdk_blob *blob,
				const void *esnap_id, uint32_t id_len,
				struct spdk_bs_dev **_bs_dev);

/**
 * \brief Make a shallow copy of lvol over a bdev
 *
 * \param lvol Handle to lvol
 * \param bdev_name Name of the bdev to copy on
 * \param status_cb_fn Called repeatedly during operation with status updates
 * \param status_cb_arg Argument passed to function status_cb_fn.
 * \param cb_fn Completion callback
 * \param cb_arg Completion callback custom arguments
 *
 * \return 0 if operation starts correctly, negative errno on failure.
 */
int vbdev_lvol_shallow_copy(struct spdk_lvol *lvol, const char *bdev_name,
			    spdk_blob_shallow_copy_status status_cb_fn, void *status_cb_arg,
			    spdk_lvol_op_complete cb_fn, void *cb_arg);

/**
 * \brief Set an external snapshot as the parent of a lvol.
 *
 * \param lvol Handle to lvol
 * \param esnap_name Name of the bdev that acts as external snapshot
 * \param cb_fn Completion callback
 * \param cb_arg Completion callback custom arguments
 */
void vbdev_lvol_set_external_parent(struct spdk_lvol *lvol, const char *esnap_name,
				    spdk_lvol_op_complete cb_fn, void *cb_arg);

/* Sets the upper NBITS_PRIORITY_CLASS bits of all future logical block addresses of the underlying blob to 
the lvol's priority class bits. These bits must be cleared when the I/O reaches the lvolstore and added
again when it exits the lvolstore so that no internal lvolstore operation sees these bits.
*/
void vbdev_lvol_set_io_priority_class(struct spdk_lvol* lvol);

/*
 * This harness measures write mirroring. Writes, write-zeroes and unmaps
 * submitted directly to the source lvol on its leader go to the local blob
 * and the remote bdev.
 * After successful remote submission, host completion waits for both legs.
 *
 * Call stop on the same SPDK thread that called start for the lvol (the RPC
 * thread). The stop callback runs on that thread.
 */

/*
 * Start mirroring the lvol to the bdev named remote_bdev. lvol_id 0: namespace
 * mode, the remote bdev is the target lvol itself and must have the lvol's size.
 * lvol_id 1..0xFFFE: hublvol mode, the remote bdev is the target lvstore's
 * hublvol and lvol_id the target lvol's map id. Synchronous: -EINVAL, -EPERM
 * (lvstore not leader), -EEXIST (already mirrored), -ENOMEM, -ENODEV.
 */
int vbdev_lvol_sync_start(struct spdk_lvol *lvol, const char *remote_bdev, uint32_t lvol_id);

/*
 * Stop mirroring the lvol: new writes stay local at once. Calls cb_fn once every
 * mirrored write has completed and the remote bdev is closed. -ENOENT when the
 * lvol is not mirrored (cb_fn is then not called).
 */
int vbdev_lvol_sync_stop(struct spdk_lvol *lvol, spdk_lvol_op_complete cb_fn, void *cb_arg);

#endif /* SPDK_VBDEV_LVOL_H */
