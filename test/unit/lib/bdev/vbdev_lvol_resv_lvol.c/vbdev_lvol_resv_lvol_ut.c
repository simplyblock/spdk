/*   SPDX-License-Identifier: BSD-3-Clause
 *   Copyright (C) 2026 simplyblock GmbH.
 *   All rights reserved.
 */

/*
 * Unit tests of module/bdev/lvol/vbdev_lvol_resv_lvol.c: the reservation lvol's
 * block 0 and slot format, and the create (leader) and register (other nodes) steps.
 * The lvol module and the blobstore are stubbed; the reservation lvol's blocks live
 * in g_disk.
 */

#include "spdk/stdinc.h"

#include "spdk_internal/cunit.h"
#include "common/lib/ut_multithread.c"
#include "bdev/lvol/vbdev_lvol_resv_lvol.c"

/* --- stubs ----------------------------------------------------------------- */

static struct spdk_lvol_store g_lvs;
static struct lvol_store_bdev g_lvs_bdev;
static struct spdk_lvol g_lvol;
static struct spdk_blob *g_blob = (struct spdk_blob *)0x1234;
static bool g_marked;
static int g_bs_dev;

/* The reservation lvol's first blocks */
static uint8_t g_disk[64][VBDEV_LVOL_RESV_BLOCK];
static int g_writes, g_reads, g_io_rc;
/* An IO held back until ut_io_release() */
static bool g_io_hold;
static spdk_blob_op_complete g_held_cb;
static void *g_held_arg;
static int g_creates, g_registers, g_syncs;

struct lvol_store_bdev *
vbdev_get_lvs_bdev_by_lvs(struct spdk_lvol_store *lvs)
{
	return lvs == &g_lvs ? &g_lvs_bdev : NULL;
}

int
vbdev_lvol_create(struct spdk_lvol_store *lvs, const char *name, uint64_t sz,
		  bool thin_provision, enum lvol_clear_method clear_method, int8_t lvol_priority_class,
		  uint8_t geometry, spdk_lvol_op_with_handle_complete cb_fn, void *cb_arg)
{
	g_creates++;
	CU_ASSERT(strcmp(name, VBDEV_LVOL_RESV_LVOL_NAME) == 0);
	CU_ASSERT(sz == 256ULL * 1024 * 1024);
	CU_ASSERT(!thin_provision);
	snprintf(g_lvol.name, sizeof(g_lvol.name), "%s", name);
	TAILQ_INSERT_TAIL(&lvs->lvols, &g_lvol, link);
	cb_fn(cb_arg, &g_lvol, 0);
	return 0;
}

int
vbdev_lvol_register(struct spdk_lvol_store *lvs, const char *name, const char *registered_uuid,
		    uint64_t blobid, bool thin_provision, enum lvol_clear_method clear_method,
		    int8_t lvol_priority_class, spdk_lvol_op_with_handle_complete cb_fn, void *cb_arg)
{
	g_registers++;
	CU_ASSERT(blobid == g_lvol.blob_id);
	snprintf(g_lvol.name, sizeof(g_lvol.name), "%s", name);
	TAILQ_INSERT_TAIL(&lvs->lvols, &g_lvol, link);
	cb_fn(cb_arg, &g_lvol, 0);
	return 0;
}

int
spdk_blob_get_xattr_value(struct spdk_blob *blob, const char *name, const void **value,
			  size_t *value_len)
{
	static uint32_t version = VBDEV_LVOL_RESV_LVOL_VERSION;

	if (!g_marked || blob != g_blob || strcmp(name, VBDEV_LVOL_RESV_LVOL_XATTR) != 0) {
		return -ENOENT;
	}
	*value = &version;
	*value_len = sizeof(version);
	return 0;
}

int
spdk_blob_set_xattr(struct spdk_blob *blob, const char *name, const void *value, uint16_t value_len)
{
	CU_ASSERT(strcmp(name, VBDEV_LVOL_RESV_LVOL_XATTR) == 0);
	g_marked = true;
	return 0;
}

void
spdk_blob_sync_md(struct spdk_blob *blob, bool md_drain, spdk_blob_op_complete cb_fn, void *cb_arg)
{
	g_syncs++;
	cb_fn(cb_arg, 0);
}

uint64_t
spdk_bs_get_io_unit_size(struct spdk_blob_store *bs)
{
	return 512;
}

/* The shape of an lvol found by name: thick, 64 clusters of 4 MiB = 256 MiB */
static bool g_thin;
static uint64_t g_clusters;

bool
spdk_blob_is_thin_provisioned(struct spdk_blob *blob)
{
	return g_thin;
}

uint64_t
spdk_blob_get_num_clusters(struct spdk_blob *blob)
{
	return g_clusters;
}

uint64_t
spdk_bs_get_cluster_size(struct spdk_blob_store *bs)
{
	return 4ULL * 1024 * 1024;
}

static int
ut_bs_ch_create(void *io_device, void *ctx_buf)
{
	return 0;
}

static void
ut_bs_ch_destroy(void *io_device, void *ctx_buf)
{
}

struct spdk_io_channel *
spdk_bs_alloc_io_channel(struct spdk_blob_store *bs)
{
	return spdk_get_io_channel(&g_bs_dev);
}

static void
ut_io_done(spdk_blob_op_complete cb_fn, void *cb_arg)
{
	if (g_io_hold) {
		g_held_cb = cb_fn;
		g_held_arg = cb_arg;
		return;
	}
	cb_fn(cb_arg, g_io_rc);
}

static void
ut_io_release(void)
{
	spdk_blob_op_complete cb = g_held_cb;

	g_io_hold = false;
	g_held_cb = NULL;
	cb(g_held_arg, g_io_rc);
}

void
spdk_blob_io_write(struct spdk_blob *blob, struct spdk_io_channel *channel,
		   void *payload, uint64_t offset, uint64_t length,
		   spdk_blob_op_complete cb_fn, void *cb_arg)
{
	/* 4 KiB in 512-byte io units */
	CU_ASSERT(length == 8);
	CU_ASSERT(offset % 8 == 0);
	SPDK_CU_ASSERT_FATAL(offset / 8 < SPDK_COUNTOF(g_disk));
	if (g_io_rc == 0) {
		memcpy(g_disk[offset / 8], payload, VBDEV_LVOL_RESV_BLOCK);
	}
	g_writes++;
	ut_io_done(cb_fn, cb_arg);
}

void
spdk_blob_io_read(struct spdk_blob *blob, struct spdk_io_channel *channel,
		  void *payload, uint64_t offset, uint64_t length,
		  spdk_blob_op_complete cb_fn, void *cb_arg)
{
	CU_ASSERT(length == 8);
	SPDK_CU_ASSERT_FATAL(offset / 8 < SPDK_COUNTOF(g_disk));
	memcpy(payload, g_disk[offset / 8], VBDEV_LVOL_RESV_BLOCK);
	g_reads++;
	ut_io_done(cb_fn, cb_arg);
}

/* The state each lvol holds in memory, by map id: 32 bytes, generation at 16 */
static uint8_t g_cache[64][32];
static bool g_cached[64];
static int g_applies[64];
static int g_claims;

static void
ut_state(uint8_t *buf, uint64_t gen)
{
	memset(buf, 0, 32);
	memcpy(buf, "SBRV", 4);
	memcpy(buf + 16, &gen, sizeof(gen));
}

static uint64_t
ut_gen(const uint8_t *buf)
{
	uint64_t gen;

	memcpy(&gen, buf + 16, sizeof(gen));
	return gen;
}

bool
vbdev_lvol_resv_state_generation(const void *buf, size_t len, uint64_t *generation)
{
	if (len < 32 || memcmp(buf, "SBRV", 4) != 0) {
		return false;
	}
	*generation = ut_gen(buf);
	return true;
}

int
vbdev_lvol_resv_cache_copy(struct spdk_lvol *lvol, void **buf, size_t *len)
{
	if (!g_cached[lvol->map_id]) {
		return -ENOENT;
	}
	*buf = malloc(32);
	memcpy(*buf, g_cache[lvol->map_id], 32);
	*len = 32;
	return 0;
}

int
vbdev_lvol_resv_cache_apply(struct spdk_lvol *lvol, const void *buf, size_t len)
{
	CU_ASSERT(len == 32);
	if (g_cached[lvol->map_id] && ut_gen(g_cache[lvol->map_id]) >= ut_gen(buf)) {
		return 1;
	}
	memcpy(g_cache[lvol->map_id], buf, 32);
	g_cached[lvol->map_id] = true;
	g_applies[lvol->map_id]++;
	return 0;
}

int
vbdev_lvol_resv_claim(struct spdk_lvol *lvol)
{
	g_claims++;
	return 0;
}

static int g_unclaims;
void
vbdev_lvol_resv_unclaim_bdev(struct spdk_lvol *lvol)
{
	g_unclaims++;
}

/* --- helpers --------------------------------------------------------------- */

static struct spdk_lvol *g_cb_lvol;
static int g_cb_rc;
static int g_cb_calls;

static void
ut_done(void *cb_arg, struct spdk_lvol *lvol, int rc)
{
	g_cb_lvol = lvol;
	g_cb_rc = rc;
	g_cb_calls++;
}

static void
ut_node_init(bool leader)
{
	memset(&g_lvs, 0, sizeof(g_lvs));
	memset(&g_lvs_bdev, 0, sizeof(g_lvs_bdev));
	memset(&g_lvol, 0, sizeof(g_lvol));
	memset(g_disk, 0, sizeof(g_disk));
	TAILQ_INIT(&g_lvs.lvols);
	snprintf(g_lvs.name, sizeof(g_lvs.name), "LVS_8");
	spdk_uuid_generate(&g_lvs.uuid);
	g_lvs.leader = leader;
	g_lvs.thread = spdk_get_thread();
	g_lvs_bdev.lvs = &g_lvs;
	g_lvol.lvol_store = &g_lvs;
	g_lvol.blob = g_blob;
	g_lvol.blob_id = 0x100000007ULL;
	g_lvol.map_id = 0;
	snprintf(g_lvol.unique_id, sizeof(g_lvol.unique_id), "resv");
	g_marked = false;
	g_thin = false;
	g_clusters = 64;
	g_writes = g_reads = g_io_rc = 0;
	g_creates = g_registers = g_syncs = 0;
	g_cb_calls = 0;
	g_cb_lvol = NULL;
	g_cb_rc = 1;
}

static void
ut_node_fini(void)
{
	vbdev_lvol_resv_lvol_detach(&g_lvs_bdev, NULL, NULL);
	poll_threads();
}

/* --- format ---------------------------------------------------------------- */

static void
test_hdr_format(void)
{
	struct vbdev_lvol_resv_hdr hdr;
	struct spdk_uuid lvs_uuid, other;

	spdk_uuid_generate(&lvs_uuid);
	spdk_uuid_generate(&other);

	vbdev_lvol_resv_hdr_init(&hdr, &lvs_uuid, 7, VBDEV_LVOL_RESV_HDR_ACTIVE);
	vbdev_lvol_resv_hdr_bump(&hdr, 9);
	vbdev_lvol_resv_hdr_seal(&hdr);
	CU_ASSERT(vbdev_lvol_resv_hdr_check(&hdr, &lvs_uuid) == 0);
	CU_ASSERT(hdr.global_gen == 7 && hdr.flags == VBDEV_LVOL_RESV_HDR_ACTIVE);

	/* One counter covers 32 map ids: 0..31 share map id 9's */
	CU_ASSERT(VBDEV_LVOL_RESV_MAP_IDS_PER_GROUP == 32);
	CU_ASSERT(vbdev_lvol_resv_hdr_counter(&hdr, 0) == 1);
	CU_ASSERT(vbdev_lvol_resv_hdr_counter(&hdr, 31) == 1);
	CU_ASSERT(vbdev_lvol_resv_hdr_counter(&hdr, 32) == 0);
	/* The last map id has a counter too, and a counter wraps */
	vbdev_lvol_resv_hdr_bump(&hdr, 65535);
	CU_ASSERT(hdr.counters[VBDEV_LVOL_RESV_GROUPS - 1] == 1);
	for (int i = 0; i < 255; i++) {
		vbdev_lvol_resv_hdr_bump(&hdr, 65535);
	}
	CU_ASSERT(hdr.counters[VBDEV_LVOL_RESV_GROUPS - 1] == 0);
	/* (256 bumps restored what was sealed; one more is a change) */
	vbdev_lvol_resv_hdr_bump(&hdr, 65535);

	/* A change after the seal is a torn block */
	CU_ASSERT(vbdev_lvol_resv_hdr_check(&hdr, &lvs_uuid) == -EILSEQ);
	vbdev_lvol_resv_hdr_seal(&hdr);
	CU_ASSERT(vbdev_lvol_resv_hdr_check(&hdr, &lvs_uuid) == 0);

	/* Another lvolstore's block 0 */
	CU_ASSERT(vbdev_lvol_resv_hdr_check(&hdr, &other) == -EXDEV);

	/* Never written */
	memset(&hdr, 0, sizeof(hdr));
	CU_ASSERT(vbdev_lvol_resv_hdr_check(&hdr, &lvs_uuid) == -EILSEQ);

	/* A version this code does not know */
	vbdev_lvol_resv_hdr_init(&hdr, &lvs_uuid, 1, 0);
	hdr.version = 2;
	vbdev_lvol_resv_hdr_seal(&hdr);
	CU_ASSERT(vbdev_lvol_resv_hdr_check(&hdr, &lvs_uuid) == -ENOTSUP);
}

static void
test_slot_format(void)
{
	struct vbdev_lvol_resv_slot slot;
	struct spdk_uuid lvol_uuid, other;
	uint8_t state[VBDEV_LVOL_RESV_STATE_MAX + 1];
	const void *got;
	size_t len;
	uint64_t gen;

	spdk_uuid_generate(&lvol_uuid);
	spdk_uuid_generate(&other);
	memset(state, 0xab, sizeof(state));

	/* The largest state round-trips */
	CU_ASSERT(vbdev_lvol_resv_slot_encode(&slot, 3, &lvol_uuid, 5, state,
					      VBDEV_LVOL_RESV_STATE_MAX) == 0);
	CU_ASSERT(vbdev_lvol_resv_slot_check(&slot, 3, &lvol_uuid, &got, &len, &gen) == 0);
	CU_ASSERT(len == VBDEV_LVOL_RESV_STATE_MAX && gen == 5);
	CU_ASSERT(memcmp(got, state, len) == 0);

	/* Too large for a slot */
	CU_ASSERT(vbdev_lvol_resv_slot_encode(&slot, 3, &lvol_uuid, 5, state,
					      VBDEV_LVOL_RESV_STATE_MAX + 1) == -EINVAL);

	/* At the wrong position */
	CU_ASSERT(vbdev_lvol_resv_slot_encode(&slot, 3, &lvol_uuid, 5, state, 64) == 0);
	CU_ASSERT(vbdev_lvol_resv_slot_check(&slot, 4, &lvol_uuid, &got, &len, &gen) == -EINVAL);

	/* An old lvol's slot holds nothing for the new one */
	CU_ASSERT(vbdev_lvol_resv_slot_check(&slot, 3, &other, &got, &len, &gen) == -ENOENT);

	/* Torn */
	slot.state[0] ^= 1;
	CU_ASSERT(vbdev_lvol_resv_slot_check(&slot, 3, &lvol_uuid, &got, &len, &gen) == -EILSEQ);

	/* Empty, and never written */
	CU_ASSERT(vbdev_lvol_resv_slot_encode(&slot, 3, &lvol_uuid, 6, NULL, 0) == 0);
	CU_ASSERT(vbdev_lvol_resv_slot_check(&slot, 3, &lvol_uuid, &got, &len, &gen) == -ENOENT);
	memset(&slot, 0, sizeof(slot));
	CU_ASSERT(vbdev_lvol_resv_slot_check(&slot, 3, &lvol_uuid, &got, &len, &gen) == -ENOENT);
}

/* --- create ---------------------------------------------------------------- */

static void
test_create(void)
{
	struct vbdev_lvol_resv_hdr *hdr = (struct vbdev_lvol_resv_hdr *)g_disk[0];

	/* Only the leader creates it */
	ut_node_init(false);
	vbdev_lvol_resv_lvol_create(&g_lvs, ut_done, NULL);
	poll_threads();
	CU_ASSERT(g_cb_rc == -EPERM && g_cb_lvol == NULL);
	CU_ASSERT(g_creates == 0);
	ut_node_fini();

	/* The leader creates a thick lvol, marks it, and writes block 0, not active */
	ut_node_init(true);
	vbdev_lvol_resv_lvol_create(&g_lvs, ut_done, NULL);
	poll_threads();
	CU_ASSERT(g_cb_rc == 0 && g_cb_lvol == &g_lvol);
	CU_ASSERT(g_creates == 1 && g_marked && g_syncs == 1 && g_writes == 1);
	CU_ASSERT(vbdev_lvol_resv_hdr_check(hdr, &g_lvs.uuid) == 0);
	CU_ASSERT(hdr->flags == 0 && hdr->global_gen == 1);
	CU_ASSERT(vbdev_lvol_resv_lvol_get(&g_lvs) == &g_lvol);

	/* Called again: it already exists */
	vbdev_lvol_resv_lvol_create(&g_lvs, ut_done, NULL);
	poll_threads();
	CU_ASSERT(g_cb_rc == -EEXIST && g_cb_lvol == &g_lvol);
	CU_ASSERT(g_creates == 1 && g_writes == 1);
	ut_node_fini();
}

/* A create that stopped after the lvol was made goes on with that lvol */
static void
test_create_resumes(void)
{
	struct vbdev_lvol_resv_hdr *hdr = (struct vbdev_lvol_resv_hdr *)g_disk[0];

	/* The lvol exists, not marked yet */
	ut_node_init(true);
	snprintf(g_lvol.name, sizeof(g_lvol.name), VBDEV_LVOL_RESV_LVOL_NAME);
	TAILQ_INSERT_TAIL(&g_lvs.lvols, &g_lvol, link);
	vbdev_lvol_resv_lvol_create(&g_lvs, ut_done, NULL);
	poll_threads();
	CU_ASSERT(g_cb_rc == 0 && g_creates == 0 && g_marked && g_writes == 1);
	ut_node_fini();

	/* A user's lvol with that name, thin or of another size, is never taken */
	ut_node_init(true);
	snprintf(g_lvol.name, sizeof(g_lvol.name), VBDEV_LVOL_RESV_LVOL_NAME);
	TAILQ_INSERT_TAIL(&g_lvs.lvols, &g_lvol, link);
	g_thin = true;
	vbdev_lvol_resv_lvol_create(&g_lvs, ut_done, NULL);
	poll_threads();
	CU_ASSERT(g_cb_rc == -EEXIST && g_cb_lvol == NULL);
	g_thin = false;
	g_clusters = 10;
	vbdev_lvol_resv_lvol_create(&g_lvs, ut_done, NULL);
	poll_threads();
	CU_ASSERT(g_cb_rc == -EEXIST && g_cb_lvol == NULL);
	CU_ASSERT(!g_marked && g_writes == 0 && g_creates == 0);
	ut_node_fini();

	/* Block 0 failed: not attached, and the next create writes it again */
	ut_node_init(true);
	g_io_rc = -EIO;
	vbdev_lvol_resv_lvol_create(&g_lvs, ut_done, NULL);
	poll_threads();
	CU_ASSERT(g_cb_rc == -EIO);
	CU_ASSERT(vbdev_lvol_resv_lvol_get(&g_lvs) == NULL);
	g_io_rc = 0;
	vbdev_lvol_resv_lvol_create(&g_lvs, ut_done, NULL);
	poll_threads();
	CU_ASSERT(g_cb_rc == 0 && g_creates == 1 && g_writes == 2);
	CU_ASSERT(vbdev_lvol_resv_hdr_check(hdr, &g_lvs.uuid) == 0);
	CU_ASSERT(vbdev_lvol_resv_lvol_get(&g_lvs) == &g_lvol);
	ut_node_fini();
}

/* --- register -------------------------------------------------------------- */

static void
test_register(void)
{
	struct vbdev_lvol_resv_hdr *hdr = (struct vbdev_lvol_resv_hdr *)g_disk[0];
	char uuid[SPDK_UUID_STRING_LEN] = "00000000-0000-0000-0000-000000000001";

	/* What the leader wrote */
	ut_node_init(false);
	vbdev_lvol_resv_hdr_init(hdr, &g_lvs.uuid, 1, 0);
	vbdev_lvol_resv_hdr_seal(hdr);
	g_marked = true;
	vbdev_lvol_resv_lvol_register(&g_lvs, uuid, g_lvol.blob_id, ut_done, NULL);
	poll_threads();
	CU_ASSERT(g_cb_rc == 0 && g_cb_lvol == &g_lvol);
	CU_ASSERT(g_registers == 1 && g_reads == 1 && g_writes == 0);
	CU_ASSERT(vbdev_lvol_resv_lvol_get(&g_lvs) == &g_lvol);

	/* Called again: already registered */
	vbdev_lvol_resv_lvol_register(&g_lvs, uuid, g_lvol.blob_id, ut_done, NULL);
	poll_threads();
	CU_ASSERT(g_cb_rc == -EEXIST && g_cb_lvol == &g_lvol && g_registers == 1);
	ut_node_fini();

	/* An lvol without the marker is refused */
	ut_node_init(false);
	vbdev_lvol_resv_lvol_register(&g_lvs, uuid, g_lvol.blob_id, ut_done, NULL);
	poll_threads();
	CU_ASSERT(g_cb_rc == -EINVAL);
	CU_ASSERT(vbdev_lvol_resv_lvol_get(&g_lvs) == NULL);
	ut_node_fini();

	/* Block 0 of another lvolstore is refused, and nothing stays attached; the lvol
	 * already open is used by the next try */
	ut_node_init(false);
	g_marked = true;
	{
		struct spdk_uuid other;

		spdk_uuid_generate(&other);
		vbdev_lvol_resv_hdr_init(hdr, &other, 1, 0);
		vbdev_lvol_resv_hdr_seal(hdr);
	}
	vbdev_lvol_resv_lvol_register(&g_lvs, uuid, g_lvol.blob_id, ut_done, NULL);
	poll_threads();
	CU_ASSERT(g_cb_rc == -EXDEV);
	CU_ASSERT(vbdev_lvol_resv_lvol_get(&g_lvs) == NULL);
	vbdev_lvol_resv_hdr_init(hdr, &g_lvs.uuid, 1, 0);
	vbdev_lvol_resv_hdr_seal(hdr);
	vbdev_lvol_resv_lvol_register(&g_lvs, uuid, g_lvol.blob_id, ut_done, NULL);
	poll_threads();
	CU_ASSERT(g_cb_rc == 0 && g_registers == 1);
	ut_node_fini();
}

/* --- examine and detach ---------------------------------------------------- */

static void
test_attach_detach(void)
{
	struct spdk_lvol other = {};

	/* Found on examine by its marker */
	ut_node_init(true);
	CU_ASSERT(!vbdev_lvol_resv_lvol_is_marked(&g_lvol));
	g_marked = true;
	CU_ASSERT(vbdev_lvol_resv_lvol_is_marked(&g_lvol));
	CU_ASSERT(vbdev_lvol_resv_lvol_attach(&g_lvol) == 0);
	CU_ASSERT(vbdev_lvol_resv_lvol_attach(&g_lvol) == 0);
	other.lvol_store = &g_lvs;
	CU_ASSERT(vbdev_lvol_resv_lvol_attach(&other) == -EEXIST);

	/* The lvolstore goes while block 0 is in flight: the completion frees it, and the
	 * create answers -ENODEV */
	ut_node_fini();
	ut_node_init(true);
	g_io_hold = true;
	vbdev_lvol_resv_lvol_create(&g_lvs, ut_done, NULL);
	poll_threads();
	CU_ASSERT(g_cb_calls == 0);
	vbdev_lvol_resv_lvol_detach(&g_lvs_bdev, NULL, NULL);
	CU_ASSERT(g_lvs_bdev.resv_store == NULL);
	ut_io_release();
	poll_threads();
	CU_ASSERT(g_cb_calls == 1 && g_cb_rc == -ENODEV);
	ut_node_fini();
}

/* --- activation, writes, polls ---------------------------------------------- */

/* Two user lvols next to the reservation lvol (map id 1): A at map id 2 with a state
 * in memory, B at map id 3 without */
static struct spdk_lvol g_a, g_b;
static int g_done_rc, g_done_calls;

static void
ut_step_done(void *cb_arg, int rc)
{
	g_done_rc = rc;
	g_done_calls++;
}

static void
ut_user_lvol(struct spdk_lvol *lvol, uint16_t map_id)
{
	memset(lvol, 0, sizeof(*lvol));
	lvol->lvol_store = &g_lvs;
	lvol->blob = (struct spdk_blob *)(uintptr_t)(0x5000 + map_id);
	lvol->blob_id = 0x200 + map_id;
	lvol->map_id = map_id;
	spdk_uuid_generate(&lvol->uuid);
	snprintf(lvol->unique_id, sizeof(lvol->unique_id), "user%u", map_id);
	TAILQ_INSERT_TAIL(&g_lvs.lvols, lvol, link);
}

/* A node with the reservation lvol attached and block 0 as the leader created it */
static void
ut_resv_node(bool leader, bool fresh_disk)
{
	struct vbdev_lvol_resv_hdr *hdr = (struct vbdev_lvol_resv_hdr *)g_disk[0];
	static uint8_t disk[64][VBDEV_LVOL_RESV_BLOCK];
	struct spdk_uuid lvs_uuid = g_lvs.uuid;
	struct spdk_uuid a = g_a.uuid, b = g_b.uuid;

	memcpy(disk, g_disk, sizeof(disk));
	ut_node_init(leader);
	if (!fresh_disk) {
		/* The same lvolstore and lvols, as another node sees them */
		memcpy(g_disk, disk, sizeof(disk));
		g_lvs.uuid = lvs_uuid;
	}
	g_lvol.map_id = 1;
	TAILQ_INSERT_TAIL(&g_lvs.lvols, &g_lvol, link);
	ut_user_lvol(&g_a, 2);
	ut_user_lvol(&g_b, 3);
	if (!fresh_disk) {
		g_a.uuid = a;
		g_b.uuid = b;
	} else {
		vbdev_lvol_resv_hdr_init(hdr, &g_lvs.uuid, 1, 0);
		vbdev_lvol_resv_hdr_seal(hdr);
	}
	g_marked = true;
	memset(g_cached, 0, sizeof(g_cached));
	memset(g_applies, 0, sizeof(g_applies));
	g_done_calls = 0;
	g_done_rc = 1;
	CU_ASSERT(vbdev_lvol_resv_lvol_attach(&g_lvol) == 0);
}

static void
test_activate(void)
{
	struct vbdev_lvol_resv_hdr *hdr = (struct vbdev_lvol_resv_hdr *)g_disk[0];
	const void *state;
	size_t len;
	uint64_t gen;

	/* Only the leader activates */
	ut_resv_node(false, true);
	vbdev_lvol_resv_lvol_activate(&g_lvs, ut_step_done, NULL);
	CU_ASSERT(g_done_rc == -EPERM);
	ut_node_fini();

	ut_resv_node(true, true);
	ut_state(g_cache[2], 5);
	g_cached[2] = true;
	CU_ASSERT(!vbdev_lvol_resv_lvol_writes_slots(&g_lvs));
	vbdev_lvol_resv_lvol_activate(&g_lvs, ut_step_done, NULL);
	poll_threads();
	CU_ASSERT(g_done_calls == 1 && g_done_rc == 0);
	/* A's state is in its slot; B's slot is written empty, owned by B */
	CU_ASSERT(vbdev_lvol_resv_slot_check((void *)g_disk[2], 2, &g_a.uuid, &state, &len, &gen) == 0);
	CU_ASSERT(len == 32 && gen == 5);
	CU_ASSERT(((struct vbdev_lvol_resv_slot *)g_disk[3])->magic == VBDEV_LVOL_RESV_SLOT_MAGIC);
	CU_ASSERT(vbdev_lvol_resv_slot_check((void *)g_disk[3], 3, &g_b.uuid, &state, &len, &gen) ==
		  -ENOENT);
	/* The reservation lvol has no slot of its own */
	CU_ASSERT(((struct vbdev_lvol_resv_slot *)g_disk[1])->magic == 0);
	/* Block 0: ACTIVE, group 0 counted twice (A and B), one generation per write */
	CU_ASSERT(vbdev_lvol_resv_hdr_check(hdr, &g_lvs.uuid) == 0);
	CU_ASSERT(hdr->flags & VBDEV_LVOL_RESV_HDR_ACTIVE);
	CU_ASSERT(vbdev_lvol_resv_hdr_counter(hdr, 2) == 2);
	CU_ASSERT(hdr->global_gen == 4);
	CU_ASSERT(vbdev_lvol_resv_lvol_writes_slots(&g_lvs));
	CU_ASSERT(g_claims > 0);

	/* Called again */
	vbdev_lvol_resv_lvol_activate(&g_lvs, ut_step_done, NULL);
	CU_ASSERT(g_done_rc == -EEXIST);

	/* A reservation command on the leader: slot, then block 0 */
	ut_state(g_cache[2], 6);
	vbdev_lvol_resv_lvol_write(&g_a, g_cache[2], 32, ut_step_done, NULL);
	poll_threads();
	CU_ASSERT(g_done_rc == 0);
	CU_ASSERT(vbdev_lvol_resv_slot_check((void *)g_disk[2], 2, &g_a.uuid, &state, &len, &gen) == 0);
	CU_ASSERT(gen == 6 && hdr->global_gen == 5);

	/* The reservation lvol itself is never written as a slot */
	vbdev_lvol_resv_lvol_write(&g_lvol, g_cache[2], 32, ut_step_done, NULL);
	CU_ASSERT(g_done_rc == -EINVAL);

	/* Leadership moved: a queued write is refused */
	g_lvs.leader = false;
	vbdev_lvol_resv_lvol_write(&g_a, g_cache[2], 32, ut_step_done, NULL);
	poll_threads();
	CU_ASSERT(g_done_rc == -EPERM);
	ut_node_fini();
}

/* A reservation command during the activation lands after the activation's write of
 * its lvol, so the newer state wins */
static void
test_activate_with_command(void)
{
	uint8_t newer[32];
	const void *state;
	size_t len;
	uint64_t gen;

	ut_resv_node(true, true);
	ut_state(g_cache[2], 5);
	g_cached[2] = true;
	g_io_hold = true;
	vbdev_lvol_resv_lvol_activate(&g_lvs, ut_step_done, NULL);
	CU_ASSERT(vbdev_lvol_resv_lvol_writes_slots(&g_lvs));
	ut_state(newer, 9);
	vbdev_lvol_resv_lvol_write(&g_a, newer, sizeof(newer), ut_step_done, NULL);
	ut_io_release();
	poll_threads();
	CU_ASSERT(g_done_calls == 2 && g_done_rc == 0);
	CU_ASSERT(vbdev_lvol_resv_slot_check((void *)g_disk[2], 2, &g_a.uuid, &state, &len, &gen) == 0);
	CU_ASSERT(gen == 9);
	ut_node_fini();

	/* A failed slot write leaves block 0 not active */
	ut_resv_node(true, true);
	g_io_rc = -EIO;
	vbdev_lvol_resv_lvol_activate(&g_lvs, ut_step_done, NULL);
	poll_threads();
	CU_ASSERT(g_done_rc == -EIO);
	CU_ASSERT(!vbdev_lvol_resv_lvol_writes_slots(&g_lvs));
	g_io_rc = 0;
	vbdev_lvol_resv_lvol_activate(&g_lvs, ut_step_done, NULL);
	poll_threads();
	CU_ASSERT(g_done_rc == 0);
	ut_node_fini();
}

static void
test_poller(void)
{
	struct vbdev_lvol_resv_hdr *hdr = (struct vbdev_lvol_resv_hdr *)g_disk[0];
	int reads;

	/* A secondary before the leader activated */
	ut_resv_node(false, true);
	vbdev_lvol_resv_lvol_start_poller(&g_lvs, ut_step_done, NULL);
	poll_threads();
	CU_ASSERT(g_done_rc == -EAGAIN);
	CU_ASSERT(!vbdev_lvol_resv_lvol_polling(&g_lvs));
	ut_node_fini();

	/* The leader activates with A's state */
	ut_resv_node(true, true);
	ut_state(g_cache[2], 5);
	g_cached[2] = true;
	vbdev_lvol_resv_lvol_activate(&g_lvs, ut_step_done, NULL);
	poll_threads();
	CU_ASSERT(g_done_rc == 0);
	ut_node_fini();

	/* The secondary loads every slot and polls */
	ut_resv_node(false, false);
	vbdev_lvol_resv_lvol_start_poller(&g_lvs, ut_step_done, NULL);
	poll_threads();
	CU_ASSERT(g_done_rc == 0);
	CU_ASSERT(vbdev_lvol_resv_lvol_polling(&g_lvs));
	CU_ASSERT(g_applies[2] == 1 && ut_gen(g_cache[2]) == 5);
	CU_ASSERT(g_applies[3] == 0);
	vbdev_lvol_resv_lvol_start_poller(&g_lvs, ut_step_done, NULL);
	CU_ASSERT(g_done_rc == -EEXIST);

	/* Nothing changed: one read of block 0 per poll */
	reads = g_reads;
	spdk_delay_us(VBDEV_LVOL_RESV_POLL_US);
	poll_threads();
	CU_ASSERT(g_reads == reads + 1);
	CU_ASSERT(g_applies[2] == 1);

	/* The leader changes A: its slot and block 0 */
	{
		uint8_t st[32];

		ut_state(st, 7);
		vbdev_lvol_resv_slot_encode((void *)g_disk[2], 2, &g_a.uuid, 7, st, 32);
		vbdev_lvol_resv_hdr_bump(hdr, 2);
		hdr->global_gen++;
		vbdev_lvol_resv_hdr_seal(hdr);
	}
	spdk_delay_us(VBDEV_LVOL_RESV_POLL_US);
	poll_threads();
	CU_ASSERT(g_applies[2] == 2 && ut_gen(g_cache[2]) == 7);

	/* A torn block 0 changes nothing and is read again */
	hdr->global_gen++;
	reads = g_reads;
	spdk_delay_us(VBDEV_LVOL_RESV_POLL_US);
	poll_threads();
	CU_ASSERT(g_reads == reads + 1 && g_applies[2] == 2);

	/* After a forwarded command: the slot straight from storage */
	vbdev_lvol_resv_hdr_seal(hdr);
	{
		uint8_t st[32];

		ut_state(st, 8);
		vbdev_lvol_resv_slot_encode((void *)g_disk[2], 2, &g_a.uuid, 8, st, 32);
	}
	vbdev_lvol_resv_lvol_read_into_cache(&g_a, ut_step_done, NULL);
	poll_threads();
	CU_ASSERT(g_done_rc == 0 && ut_gen(g_cache[2]) == 8);

	/* The poller stops when the lvolstore goes */
	ut_node_fini();
	spdk_delay_us(VBDEV_LVOL_RESV_POLL_US);
	poll_threads();
}

/* A node that registers, or examines, after the activation loads and polls by itself */
static void
test_load(void)
{
	ut_resv_node(true, true);
	ut_state(g_cache[2], 5);
	g_cached[2] = true;
	vbdev_lvol_resv_lvol_activate(&g_lvs, ut_step_done, NULL);
	poll_threads();
	ut_node_fini();

	ut_resv_node(false, false);
	vbdev_lvol_resv_lvol_load(&g_lvs);
	poll_threads();
	CU_ASSERT(vbdev_lvol_resv_lvol_polling(&g_lvs));
	CU_ASSERT(g_applies[2] == 1);
	ut_node_fini();
}


static int g_freed_calls;

static void
ut_freed(void *cb_arg, int rc)
{
	g_freed_calls++;
}

/* The reservation lvol closes (its bdev's destruct) only once the store is freed: no
 * IO of it in flight, the poller stopped */
static void
test_detach_waits(void)
{
	ut_resv_node(true, true);
	ut_state(g_cache[2], 5);
	g_cached[2] = true;
	vbdev_lvol_resv_lvol_activate(&g_lvs, ut_step_done, NULL);
	poll_threads();
	CU_ASSERT(vbdev_lvol_resv_lvol_is_attached(&g_lvol));
	CU_ASSERT(!vbdev_lvol_resv_lvol_is_attached(&g_a));

	/* A write in flight */
	g_io_hold = true;
	g_freed_calls = 0;
	vbdev_lvol_resv_lvol_write(&g_a, g_cache[2], 32, ut_step_done, NULL);
	vbdev_lvol_resv_lvol_detach(&g_lvs_bdev, ut_freed, NULL);
	poll_threads();
	CU_ASSERT(!vbdev_lvol_resv_lvol_is_attached(&g_lvol));
	CU_ASSERT(g_freed_calls == 0);
	ut_io_release();
	poll_threads();
	CU_ASSERT(g_freed_calls == 1);
	CU_ASSERT(g_done_rc == -ENODEV);

	/* Nothing attached: done at once */
	vbdev_lvol_resv_lvol_detach(&g_lvs_bdev, ut_freed, NULL);
	CU_ASSERT(g_freed_calls == 2);
	ut_node_fini();

	/* Shutdown gives the claim back, once */
	ut_resv_node(true, true);
	g_unclaims = 0;
	vbdev_lvol_resv_lvol_unclaim(&g_lvs);
	vbdev_lvol_resv_lvol_unclaim(&g_lvs);
	CU_ASSERT(g_unclaims == 1);
	ut_node_fini();
}


/* A third lvol in the second group of slots */
static struct spdk_lvol g_c;

/* What the leader does for a change of lvol's state */
static void
ut_leader_change(struct spdk_lvol *lvol, uint64_t state_gen, uint64_t gen_step)
{
	struct vbdev_lvol_resv_hdr *hdr = (struct vbdev_lvol_resv_hdr *)g_disk[0];
	uint8_t st[32];

	ut_state(st, state_gen);
	vbdev_lvol_resv_slot_encode((void *)g_disk[lvol->map_id], lvol->map_id, &lvol->uuid,
				    state_gen, st, 32);
	vbdev_lvol_resv_hdr_bump(hdr, lvol->map_id);
	hdr->global_gen += gen_step;
	vbdev_lvol_resv_hdr_seal(hdr);
}

/* A poll reads only the groups whose counter moved; after 256 writes or more, or a
 * rebuilt block 0, every slot */
static void
test_counters(void)
{
	struct vbdev_lvol_resv_hdr *hdr = (struct vbdev_lvol_resv_hdr *)g_disk[0];
	struct spdk_uuid c_uuid;
	int reads;

	ut_resv_node(true, true);
	ut_user_lvol(&g_c, 40);
	c_uuid = g_c.uuid;
	vbdev_lvol_resv_lvol_activate(&g_lvs, ut_step_done, NULL);
	poll_threads();
	CU_ASSERT(g_done_rc == 0);
	ut_node_fini();

	ut_resv_node(false, false);
	ut_user_lvol(&g_c, 40);
	g_c.uuid = c_uuid;
	vbdev_lvol_resv_lvol_start_poller(&g_lvs, ut_step_done, NULL);
	poll_threads();
	CU_ASSERT(g_done_rc == 0);

	/* C changes: block 0 and C's slot only, not A's or B's */
	ut_leader_change(&g_c, 3, 1);
	reads = g_reads;
	spdk_delay_us(VBDEV_LVOL_RESV_POLL_US);
	poll_threads();
	CU_ASSERT(g_reads == reads + 2);
	CU_ASSERT(g_applies[40] == 1 && g_applies[2] == 0);

	/* A changes: its group, A and B */
	ut_leader_change(&g_a, 4, 1);
	reads = g_reads;
	spdk_delay_us(VBDEV_LVOL_RESV_POLL_US);
	poll_threads();
	CU_ASSERT(g_reads == reads + 3);
	CU_ASSERT(g_applies[2] == 1);

	/* 300 writes since this node looked: a counter may have wrapped, every slot */
	ut_leader_change(&g_a, 5, 300);
	reads = g_reads;
	spdk_delay_us(VBDEV_LVOL_RESV_POLL_US);
	poll_threads();
	CU_ASSERT(g_reads == reads + 4);
	CU_ASSERT(g_applies[2] == 2);

	/* Block 0 rebuilt: its generation went back, every slot */
	vbdev_lvol_resv_hdr_init(hdr, &g_lvs.uuid, 2, VBDEV_LVOL_RESV_HDR_ACTIVE);
	vbdev_lvol_resv_hdr_seal(hdr);
	reads = g_reads;
	spdk_delay_us(VBDEV_LVOL_RESV_POLL_US);
	poll_threads();
	CU_ASSERT(g_reads == reads + 4);
	ut_node_fini();
}

/* A non-leader trusts its state for one lease after its last good poll */
static void
test_lease(void)
{
	ut_resv_node(true, true);
	vbdev_lvol_resv_lvol_activate(&g_lvs, ut_step_done, NULL);
	poll_threads();
	ut_node_fini();

	ut_resv_node(false, false);
	/* No lease before the node polls: the old path */
	CU_ASSERT(!vbdev_lvol_resv_lvol_lease_expired(&g_lvs));
	vbdev_lvol_resv_lvol_start_poller(&g_lvs, ut_step_done, NULL);
	poll_threads();
	CU_ASSERT(g_lvs.resv_lease);
	CU_ASSERT(!vbdev_lvol_resv_lvol_lease_expired(&g_lvs));

	/* Polls keep it */
	spdk_delay_us(VBDEV_LVOL_RESV_POLL_US);
	poll_threads();
	spdk_delay_us(VBDEV_LVOL_RESV_POLL_US);
	poll_threads();
	CU_ASSERT(!vbdev_lvol_resv_lvol_lease_expired(&g_lvs));

	/* A poll's read hangs: the lease runs out */
	g_io_hold = true;
	spdk_delay_us(VBDEV_LVOL_RESV_POLL_US);
	poll_threads();
	CU_ASSERT(g_held_cb != NULL);
	spdk_delay_us(VBDEV_LVOL_RESV_LEASE_US);
	poll_threads();
	CU_ASSERT(vbdev_lvol_resv_lvol_lease_expired(&g_lvs));

	/* The read comes back; the next good poll gives a new lease */
	ut_io_release();
	poll_threads();
	spdk_delay_us(VBDEV_LVOL_RESV_POLL_US);
	poll_threads();
	CU_ASSERT(!vbdev_lvol_resv_lvol_lease_expired(&g_lvs));

	/* Detached: no lease to keep */
	ut_node_fini();
	CU_ASSERT(!g_lvs.resv_lease);
}


static int g_slot_rc;
static struct vbdev_lvol_resv_slot g_slot_seen;

static void
ut_slot_read(void *cb_arg, int rc, const struct vbdev_lvol_resv_slot *slot)
{
	g_slot_rc = rc;
	if (slot != NULL) {
		memcpy(&g_slot_seen, slot, sizeof(g_slot_seen));
	}
}

/* bdev_lvol_resv_get_slot reads the slot as it is on storage */
static void
test_read_slot(void)
{
	const void *state;
	size_t len;
	uint64_t gen;

	ut_resv_node(true, true);
	ut_state(g_cache[2], 5);
	g_cached[2] = true;
	vbdev_lvol_resv_lvol_activate(&g_lvs, ut_step_done, NULL);
	poll_threads();

	g_slot_rc = 1;
	vbdev_lvol_resv_lvol_read_slot(&g_a, ut_slot_read, NULL);
	poll_threads();
	CU_ASSERT(g_slot_rc == 0);
	CU_ASSERT(vbdev_lvol_resv_slot_check(&g_slot_seen, 2, &g_a.uuid, &state, &len, &gen) == 0);
	CU_ASSERT(gen == 5);

	/* The reservation lvol has no slot to show */
	vbdev_lvol_resv_lvol_read_slot(&g_lvol, ut_slot_read, NULL);
	CU_ASSERT(g_slot_rc == -ENODEV);
	ut_node_fini();
}

int
main(int argc, char **argv)
{
	CU_pSuite suite = NULL;
	unsigned int num_failures;

	CU_initialize_registry();
	suite = CU_add_suite("vbdev_lvol_resv_lvol", NULL, NULL);
	CU_ADD_TEST(suite, test_hdr_format);
	CU_ADD_TEST(suite, test_slot_format);
	CU_ADD_TEST(suite, test_create);
	CU_ADD_TEST(suite, test_create_resumes);
	CU_ADD_TEST(suite, test_register);
	CU_ADD_TEST(suite, test_attach_detach);
	CU_ADD_TEST(suite, test_activate);
	CU_ADD_TEST(suite, test_activate_with_command);
	CU_ADD_TEST(suite, test_poller);
	CU_ADD_TEST(suite, test_load);
	CU_ADD_TEST(suite, test_detach_waits);
	CU_ADD_TEST(suite, test_counters);
	CU_ADD_TEST(suite, test_lease);
	CU_ADD_TEST(suite, test_read_slot);

	allocate_threads(1);
	set_thread(0);
	spdk_io_device_register(&g_bs_dev, ut_bs_ch_create, ut_bs_ch_destroy, 0, "ut_bs");

	num_failures = spdk_ut_run_tests(argc, argv, NULL);
	CU_cleanup_registry();

	spdk_io_device_unregister(&g_bs_dev, NULL);
	poll_threads();
	free_threads();
	return num_failures;
}
