#  SPDX-License-Identifier: BSD-3-Clause
#  Copyright (C) 2017 Intel Corporation.
#  All rights reserved.
#  Copyright (c) 2022-2023 NVIDIA CORPORATION & AFFILIATES. All rights reserved.


def bdev_lvol_create_lvstore(client, bdev_name, lvs_name, cluster_sz=None,
                             clear_method=None, num_md_pages_per_cluster_ratio=None, md_journal=False):
    """Construct a logical volume store.

    Args:
        bdev_name: bdev on which to construct logical volume store
        lvs_name: name of the logical volume store to create
        cluster_sz: cluster size of the logical volume store in bytes (optional)
        clear_method: Change clear method for data region. Available: none, unmap, write_zeroes (optional)
        num_md_pages_per_cluster_ratio: metadata pages per cluster (optional)
        md_journal: True to create the metadata journal (torn-write protection) (optional)

    Returns:
        UUID of created logical volume store.
    """
    params = {'bdev_name': bdev_name, 'lvs_name': lvs_name, 'md_journal': md_journal}
    if cluster_sz:
        params['cluster_sz'] = cluster_sz
    if clear_method:
        params['clear_method'] = clear_method
    if num_md_pages_per_cluster_ratio:
        params['num_md_pages_per_cluster_ratio'] = num_md_pages_per_cluster_ratio
    return client.call('bdev_lvol_create_lvstore', params)


def bdev_lvol_rename_lvstore(client, old_name, new_name):
    """Rename a logical volume store.

    Args:
        old_name: existing logical volume store name
        new_name: new logical volume store name
    """
    params = {
        'old_name': old_name,
        'new_name': new_name
    }
    return client.call('bdev_lvol_rename_lvstore', params)


def bdev_lvol_grow_lvstore(client, uuid=None, lvs_name=None):
    """Grow the logical volume store to fill the underlying bdev

    Args:
        uuid: UUID of logical volume store to resize (optional)
        lvs_name: name of logical volume store to resize (optional)
    """
    if (uuid and lvs_name):
        raise ValueError("Exactly one of uuid or lvs_name may be specified")
    params = {}
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name
    return client.call('bdev_lvol_grow_lvstore', params)

def bdev_lvol_update_lvstore(client, uuid=None, lvs_name=None):
    """Update the logical volume store to fill the underlying bdev

    Args:
        uuid: UUID of logical volume store to update (optional)
        lvs_name: name of logical volume store to update (optional)
    """
    if (uuid and lvs_name):
        raise ValueError("Exactly one of uuid or lvs_name may be specified")
    params = {}
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name
    return client.call('bdev_lvol_update_lvstore', params)

def bdev_lvol_apply_lvstore(client, uuid=None, lvs_name=None):
    """Apply the logical volume store to fill the underlying bdev

    Args:
        uuid: UUID of logical volume store to apply (optional)
        lvs_name: name of logical volume store to apply (optional)
    """
    if (uuid and lvs_name):
        raise ValueError("Exactly one of uuid or lvs_name may be specified")
    params = {}
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name
    return client.call('bdev_lvol_apply_lvstore', params)

def bdev_lvol_set_leader_all(client, uuid=None, lvs_name=None, lvs_leadership=False, bs_nonleadership=False):
    """Change state of the leadership

    Args:
        uuid: UUID of the lvolstore
        lvs_name: lvolstore name
        lvs_leadership: Leadership state for lvolstore (default: False)
        bs_leadership: Leadership state for blobstore (default: False)
    """ 
    params = {'lvs_leadership': lvs_leadership, 'bs_nonleadership': bs_nonleadership}
        
    if (uuid and lvs_name):
        raise ValueError("Exactly one of uuid or lvs_name may be specified")
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name
    return client.call('bdev_lvol_set_leader_all', params)

def bdev_lvs_snapshot_tree(client, uuid=None, lvs_name=None):
    """Change state of the leadership

    Args:
        uuid: UUID of the lvolstore
        lvs_name: lvolstore name
        lvs_leadership: Leadership state for lvolstore (default: False)
        bs_leadership: Leadership state for blobstore (default: False)
    """ 
    params = {}
        
    if (uuid and lvs_name):
        raise ValueError("Exactly one of uuid or lvs_name may be specified")
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name
    return client.call('bdev_lvs_snapshot_tree', params)

def bdev_lvol_block_data_port(client, uuid=None, lvs_name=None):
    """Block data port of the lvolstore

    Args:
        uuid: UUID of the lvolstore
        lvs_name: lvolstore name
    """ 
    params = {}
        
    if (uuid and lvs_name):
        raise ValueError("Exactly one of uuid or lvs_name may be specified")
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name
    return client.call('bdev_lvol_block_data_port', params)

def bdev_lvol_set_lvs_read_only(client, uuid=None, lvs_name=None, read_only=False):
    """Change state of the read only

    Args:
        uuid: UUID of the lvolstore
        lvs_name: lvolstore name
        read_only: Read only state for lvolstore (default: False)        
    """ 
    params = {'read_only': read_only}
        
    if (uuid and lvs_name):
        raise ValueError("Exactly one of uuid or lvs_name may be specified")
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name
    return client.call('bdev_lvol_set_lvs_read_only', params)

def bdev_lvol_create(client, lvol_name, size_in_mib, thin_provision=False, uuid=None, lvs_name=None, clear_method=None, lvol_priority_class=0, ndcs=0, npcs=0):
    """Create a logical volume on a logical volume store.

    Args:
        lvol_name: name of logical volume to create
        size_in_mib: desired size of logical volume in MiB (will be rounded up to a multiple of cluster size)
        thin_provision: True to enable thin provisioning
        uuid: UUID of logical volume store to create logical volume on (optional)
        lvs_name: name of logical volume store to create logical volume on (optional)
        lvol_priority_class: integer lvol priority class for priority I/O within the range [0, 15], default 0 (optional)

    Either uuid or lvs_name must be specified, but not both.

    Returns:
        Name of created logical volume block device.
    """
    if (uuid and lvs_name) or (not uuid and not lvs_name):
        raise ValueError("Either uuid or lvs_name must be specified, but not both")
    
    nbits_priority_class = 4
    min_priority_class = 0
    max_priority_class = 2**(nbits_priority_class) - 1
    if not (lvol_priority_class >= min_priority_class and lvol_priority_class <= max_priority_class):
        raise ValueError("lvol_priority_class must be in the range [{}, {}]".format(min_priority_class, max_priority_class))
    if not (ndcs >= 0 and ndcs <= 4):
        raise ValueError("ndcs must be in the range [0, 4]")
    if not (npcs >= 0 and npcs <= 4):
        raise ValueError("npcs must be in the range [0, 4]")

    params = {'lvol_name': lvol_name, 'size_in_mib': size_in_mib, 'ndcs': ndcs, 'npcs': npcs}
    if thin_provision:
        params['thin_provision'] = thin_provision
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name
    if clear_method:
        params['clear_method'] = clear_method
    params['lvol_priority_class'] = lvol_priority_class
    return client.call('bdev_lvol_create', params)

def bdev_lvol_s3_backup(client, s3_id=0, snapshot_names=None, s3_bdev=None, cluster_batch=16):
    """
    Trigger an S3 backup operation for one or more lvol snapshots.

    This RPC initiates a backup of the specified lvol snapshots to S3.
    The snapshots are processed sequentially and data is transferred
    in batches of clusters.

    Args:
        s3_id (int): Identifier this backup's objects are keyed by (required).
            Must be below 2**30 -- the data plane packs it into 30 bits of the
            I/O offset and masks rather than validates, so a larger value
            silently aliases onto another backup's keys.
        snapshot_names (list[str]): Snapshot lvol names, NEWEST FIRST (required).
            Their cluster maps are unioned first-writer-wins, so the newest
            snapshot's allocation must be seen first.
        s3_bdev (str): Name of the S3 device to write through (required).
        cluster_batch (int): Number of cluster transfer requests processed
            concurrently in the internal transfer queue (default: 16).

    Returns:
        RPC response object from the SPDK target.

    Raises:
        ValueError: If snapshot_names or s3_bdev is not provided, or s3_id is invalid.
    """
    if not snapshot_names:
        raise ValueError("snapshots names must be specified")
    if s3_id <= 0:
        raise ValueError("s3_id must be specified")
    if not s3_bdev:
        raise ValueError("s3_bdev must be specified")

    params = {'s3_id': s3_id, 'snapshot_names': snapshot_names, 's3_bdev': s3_bdev,
              'cluster_batch': cluster_batch}
    return client.call('bdev_lvol_s3_backup', params)

def bdev_lvol_s3_merge(client, uuid=None, lvs_name=None, s3_id=0, old_s3_id=0, s3_bdev=None, cluster_batch=16):
    """
    Trigger an S3 merge operation between two S3 backups.

    This RPC initiates a merge process where data from an existing
    S3 backup (old_s3_id) is merged into a new or current S3 backup
    (s3_id). The merge is performed incrementally using cluster-based
    transfers.

    Args:
        client: RPC client instance.
        s3_id (int): Identifier of the destination S3 backup (required).
        old_s3_id (int): Identifier of the source S3 backup to merge from (required).
        s3_bdev (str): Name of the S3 device holding both backups (required).
        cluster_batch (int): Number of cluster transfer requests processed
            concurrently in the internal transfer queue (default: 16).

    Returns:
        RPC response object from the SPDK target.

    Raises:
        ValueError: If s3_id or old_s3_id is not provided or invalid.
    """
    if (uuid and lvs_name) or (not uuid and not lvs_name):
        raise ValueError("Either uuid or lvs_name must be specified, but not both")
    if s3_id <= 0 or old_s3_id <= 0:
        raise ValueError("s3_id must be specified")
    if not s3_bdev:
        raise ValueError("s3_bdev must be specified")

    params = {'s3_id': s3_id, 'old_s3_id': old_s3_id, 's3_bdev': s3_bdev,
              'cluster_batch': cluster_batch}

    if uuid is not None:
        params['uuid'] = uuid
    if lvs_name is not None:
        params['lvs_name'] = lvs_name

    return client.call('bdev_lvol_s3_merge', params)

def bdev_lvol_s3_recovery(client, lvol_name=None, s3_ids=0, s3_bdev=None, cluster_batch=16):
    """
    Recover an lvol from one or more S3 backups.

    This RPC initiates a recovery process that restores the specified
    logical volume from a sequence of S3 backups. The S3 backups are
    applied in order, and data is restored incrementally using
    cluster-based transfers.

    Args:
        client: RPC client instance.
        lvol_name (str): Name of the logical volume to be recovered (required).
        s3_ids (list[int]): S3 backup identifiers forming the chain, NEWEST
            FIRST (required). Each cluster is claimed by the first identifier
            that offers it, so the newest backup's data wins and older ones fill
            the gaps. Passing these oldest-first restores stale data with no
            error.
        s3_bdev (str): Name of the S3 device to read from (required). An
            lvolstore may carry more than one -- its own bucket plus one
            attached for a restore from another cluster's bucket.
        cluster_batch (int): Number of cluster transfer requests processed
            concurrently in the internal transfer queue (default: 16).

    Returns:
        RPC response object from the SPDK target.

    Raises:
        ValueError: If lvol_name, s3_ids or s3_bdev is not provided or invalid.
    """
    if not lvol_name:
        raise ValueError("lvol_name must be specified")
    if not s3_ids:
        raise ValueError("s3_ids must be specified")
    if not s3_bdev:
        raise ValueError("s3_bdev must be specified")

    params = {'lvol_name': lvol_name, 's3_ids': s3_ids, 's3_bdev': s3_bdev,
              'cluster_batch': cluster_batch}
    return client.call('bdev_lvol_s3_recovery', params)

def bdev_lvol_s3_bdev(client, bdev=None, uuid=None, lvs_name=None):
    """
    Recover an lvol from one or more S3 backups.

    This RPC initiates a recovery process that restores the specified
    logical volume from a sequence of S3 backups. The S3 backups are
    applied in order, and data is restored incrementally using
    cluster-based transfers.

    Args:
        client: RPC client instance.
        lvol_name (str): Name of the logical volume to be recovered (required).
        s3_ids (list[int]): Ordered list of S3 backup identifiers used
            for recovery (required).
        cluster_batch (int): Number of cluster transfer requests processed
            concurrently in the internal transfer queue (default: 16).

    Returns:
        RPC response object from the SPDK target.

    Raises:
        ValueError: If lvol_name or s3_ids is not provided or invalid.
    """
    if (uuid and lvs_name) or (not uuid and not lvs_name):
        raise ValueError("Either uuid or lvs_name must be specified, but not both")
    if not bdev:
        raise ValueError("s3_bdev must be specified")

    params = {'s3_bdev': bdev}
    if uuid is not None:
        params['uuid'] = uuid
    if lvs_name is not None:
        params['lvs_name'] = lvs_name
    return client.call('bdev_lvol_s3_bdev', params)

def bdev_lvol_transfer_final_step(client, lvol_name=None, lvol_id=0, snapshot_name=None, cluster_batch=16, gateway=None, operation=None,
                                  allow_partial=False, partial_base=0, cow_landing=False):
    """Replicate a logical volume on a logical volume store.

    Args:
        name: Name of the logical volume to replicate (required)
        offset: Starting offset to replicate (default: 0)
        cluster_batch: elements count in the queue between pollers
        gateway: Name of the gateway to use for transfer (required)
        operation: action type to be useed for transfer (required)
        allow_partial: send the live volume's dirty ranges since partial_base
            instead of whole clusters (replicate only; needs cow_landing)
        partial_base: source blob id of the snapshot the destination is a clone of
        cow_landing: the destination is a clone of that snapshot (no
            pre-allocation of partial clusters, no chaining signal)
    """
    if not lvol_name:
        raise ValueError("lvol_name must be specified")
    if not gateway:
        raise ValueError("Gateway must be specified")
    if not snapshot_name:
        raise ValueError("Snapshot name must be specified")
    if lvol_id <= 0:
        raise ValueError("lvol_id must be specified")

    params = {'lvol_name': lvol_name, 'lvol_id': lvol_id, 'snapshot_name': snapshot_name, 'cluster_batch': cluster_batch, 'gateway': gateway, 'operation': operation}
    if cow_landing:
        params['cow_landing'] = True
    if allow_partial:
        params['allow_partial'] = True
        params['partial_base'] = partial_base
    return client.call('bdev_lvol_transfer_final_step', params)

def bdev_lvol_batch_transfer_final_step(client, lvol_names=None, ids=None, snapshots=None, cluster_batch=16, gateway=None, operation=None):
    """Replicate multiple logical volumes on a logical volume store.

    Args:
        lvol_names: Names of the logical volumes to replicate (required)
        ids: Destination lvol map IDs (required)
        snapshots: Snapshot names (required)
        cluster_batch: elements count in the queue between pollers
        gateway: Name of the gateway to use for transfer (required)
        operation: action type to be useed for transfer (required)
    """
    if not lvol_names:
        raise ValueError("lvol_names must be specified")
    if not ids:
        raise ValueError("ids must be specified")
    if not snapshots:
        raise ValueError("snapshots must be specified")
    if not gateway:
        raise ValueError("Gateway must be specified")
    if not operation:
        raise ValueError("Operation must be specified")

    params = {'lvol_names': lvol_names, 'ids': ids, 'snapshots': snapshots, 'cluster_batch': cluster_batch, 'gateway': gateway, 'operation': operation}
    return client.call('bdev_lvol_batch_transfer_final_step', params)

def bdev_lvol_transfer(client, lvol_name=None, lvol_id=0, offset=0, cluster_batch=16, gateway=None, operation=None,
                       priority_class=0, allow_partial=False, partial_base=0, cow_landing=False):
    """Replicate a logical volume on a logical volume store.

    Args:
        name: Name of the logical volume to replicate (required)
        lvol_id: Destination lvol map ID (optional, default 0)
        offset: Starting offset to replicate (default: 0)
        cluster_batch: elements count in the queue between pollers
        gateway: Name of the gateway to use for transfer (required)
        operation: action type to be useed for transfer (required)
        priority_class: IO priority class of the transfer's reads (optional,
            default 0 = the source lvol's own class)
        allow_partial: send only the dirty ranges of the snapshot's clusters
            (optional). The destination's landing volume must be a clone of
            the copy of the snapshot named by partial_base.
        partial_base: blob id of that snapshot (required with allow_partial)
        cow_landing: with allow_partial, do not pre-allocate partial clusters on the
            destination: their first write CoWs from the base (copy offload), no merge
    """
    if not lvol_name:
        raise ValueError("lvol_name must be specified")
    if not gateway:
        raise ValueError("Gateway must be specified")
    if not operation:
        raise ValueError("Operation must be specified")
    
    params = {'lvol_name': lvol_name, 'offset': offset, 'cluster_batch': cluster_batch, 'gateway': gateway, 'operation': operation}

    if lvol_id > 0:
        params['lvol_id'] = lvol_id

    if priority_class:
        params['priority_class'] = priority_class
    if allow_partial:
        params['allow_partial'] = True
        if cow_landing:
            params['cow_landing'] = True
        params['partial_base'] = partial_base
    return client.call('bdev_lvol_transfer', params)


def bdev_lvol_merge_base(client, lvol_name, priority_class=None):
    """Start filling a partially replicated landing volume from its base, before
    convert. Returns at once with the job's state; idempotent.

    Args:
        lvol_name: name of the landing lvol bdev
        priority_class: IO class of the merge's reads and writes (the
            replication's class); omitted: the blobs' own classes
    """
    params = {'lvol_name': lvol_name}
    if priority_class is not None:
        params['priority_class'] = priority_class
    return client.call('bdev_lvol_merge_base', params)


def bdev_lvol_merge_base_stat(client, lvol_name):
    """State of the merge job of a landing volume (none/running/done/failed).

    Args:
        lvol_name: name of the landing lvol bdev
    """
    return client.call('bdev_lvol_merge_base_stat', {'lvol_name': lvol_name})


def bdev_lvol_dirty_bitmap_info(client, lvol_name):
    """Show the in-memory dirty generation of a logical volume or snapshot.

    Args:
        lvol_name: name of the lvol bdev
    """
    return client.call('bdev_lvol_dirty_bitmap_info', {'lvol_name': lvol_name})

def bdev_lvol_transfer_stat(client, lvol_name=None):
    """Capture a snapshot transfer stat.

    Args:
        lvol_name: logical volume to get the transfer stat        

    Returns:
        Name of created logical volume snapshot.
    """
    if not lvol_name:
        raise ValueError("lvol_name must be specified")
    
    params = { 'lvol_name': lvol_name }
    return client.call('bdev_lvol_transfer_stat', params)


def bdev_lvol_set_xfer_whole_cluster_pct(client, pct):
    """Set the node-wide partial-transfer threshold: a cluster at least pct %
    dirty is sent whole instead of as its dirty ranges.

    Args:
        pct: 0..100 (100, the default: only fully dirty clusters whole;
             0: every cluster whole)

    Returns:
        {"whole_cluster_pct": the value now in effect}
    """
    return client.call('bdev_lvol_set_xfer_whole_cluster_pct', {'pct': pct})

def bdev_lvol_convert(client, lvol_name=None):
    """convert lvol to snapshot.

    Args:
        lvol_name: logical volume to convert to snapshot        

    Returns:
        True or False.
    """
    if not lvol_name:
        raise ValueError("lvol_name must be specified")
    
    params = { 'lvol_name': lvol_name }
    return client.call('bdev_lvol_convert', params)

def bdev_lvol_set_migration_flag(client, lvol_name=None):
    """Set migration flag for a logical volume.

    Args:
        lvol_name: logical volume to set migration flag

    Returns:
        True or False.
    """
    if not lvol_name:
        raise ValueError("lvol_name must be specified")

    params = { 'lvol_name': lvol_name }
    return client.call('bdev_lvol_set_migration_flag', params)

def bdev_lvol_add_clone(client, lvol_name=None, child_name=None):
    """add lvol as clone to snapshot.

    Args:
        lvol_name: logical volume to be parent
        child_name: logical volume to be clone

    Returns:
        True or False.
    """
    if not lvol_name:
        raise ValueError("lvol_name must be specified")
    if not child_name:
        raise ValueError("child_name must be specified")
    
    params = { 'lvol_name': lvol_name, 'child_name': child_name }
    return client.call('bdev_lvol_add_clone', params)

def bdev_lvol_create_hublvol(client, uuid=None, lvs_name=None, name=None):
    """Create a logical volume on a logical volume store.

    Args:        
        uuid: UUID of logical volume store to create logical volume on (optional)
        lvs_name: name of logical volume store to create logical volume on (optional)
        name: name of the logical volume to create (optional)

    Either uuid or lvs_name must be specified, but not both.

    Returns:
        Name of created logical volume block device.
    """
    if (uuid and lvs_name) or (not uuid and not lvs_name):
        raise ValueError("Either uuid or lvs_name must be specified, but not both")

    params = {}
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name
    if name:
        params['name'] = name
    return client.call('bdev_lvol_create_hublvol', params)

def bdev_lvol_delete_hublvol(client, uuid=None, lvs_name=None, name=None):
    """Delete a logical volume on a logical volume store.

    Args:        
        uuid: UUID of logical volume store to create logical volume on (optional)
        lvs_name: name of logical volume store to create logical volume on (optional)
        name: name of the logical volume to delete (optional)

    Either uuid or lvs_name must be specified, but not both.

    Returns:
        Name of created logical volume block device.
    """
    if (uuid and lvs_name) or (not uuid and not lvs_name):
        raise ValueError("Either uuid or lvs_name must be specified, but not both")

    params = {}
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name
    if name:
        params['name'] = name
    return client.call('bdev_lvol_delete_hublvol', params)

def bdev_lvol_register(client, lvol_name, registered_uuid, blobid, thin_provision=False, uuid=None, lvs_name=None, clear_method=None, lvol_priority_class=0):
    """Create a logical volume on a logical volume store.

    Args:
        lvol_name: name of logical volume to create
        size_in_mib: desired size of logical volume in MiB (will be rounded up to a multiple of cluster size)
        thin_provision: True to enable thin provisioning
        uuid: UUID of logical volume store to create logical volume on (optional)
        lvs_name: name of logical volume store to create logical volume on (optional)
        lvol_priority_class: integer lvol priority class for priority I/O within the range [0, 15], default 0 (optional)

    Either uuid or lvs_name must be specified, but not both.

    Returns:
        Name of created logical volume block device.
    """
    if (uuid and lvs_name) or (not uuid and not lvs_name):
        raise ValueError("Either uuid or lvs_name must be specified, but not both")
    if not registered_uuid:
        raise ValueError("registered_uuid must be specified")
    if not blobid:
        raise ValueError("blobid must be specified")
    
    nbits_priority_class = 4
    min_priority_class = 0
    max_priority_class = 2**(nbits_priority_class) - 1
    if not (lvol_priority_class >= min_priority_class and lvol_priority_class <= max_priority_class):
        raise ValueError("lvol_priority_class must be in the range [{}, {}]".format(min_priority_class, max_priority_class))

    params = {'lvol_name': lvol_name, 'registered_uuid': registered_uuid, 'blobid': blobid, 'lvol_priority_class': lvol_priority_class}
    if thin_provision:
        params['thin_provision'] = thin_provision
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name
    if clear_method:
        params['clear_method'] = clear_method    
    return client.call('bdev_lvol_register', params)

def bdev_lvs_dump(client, file, uuid=None, lvs_name=None):
    """Create a logical volume on a logical volume store."""
    if (uuid and lvs_name) or (not uuid and not lvs_name):
        raise ValueError("Either uuid or lvs_name must be specified, but not both")

    params = {'file': file}
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name    
    return client.call('bdev_lvs_dump', params)

def bdev_lvs_dump_tree(client, uuid=None, lvs_name=None):
    """Create a logical volume on a logical volume store."""
    if (uuid and lvs_name) or (not uuid and not lvs_name):
        raise ValueError("Either uuid or lvs_name must be specified, but not both")

    params = {}
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name    
    return client.call('bdev_lvs_dump_tree', params)

def bdev_lvol_set_priority_class(client, lvol_name, lvol_priority_class):
    """Set the I/O priority class of a logical volume.

    Args:
        lvol_name: name of logical volume to create
        lvol_priority_class: integer lvol priority class for priority I/O within the range [0, 15]
    """
    nbits_priority_class = 4
    min_priority_class = 0
    max_priority_class = 2**(nbits_priority_class) - 1
    if not (lvol_priority_class >= min_priority_class and lvol_priority_class <= max_priority_class):
        raise ValueError("lvol_priority_class must be in the range [{}, {}]".format(min_priority_class, max_priority_class))
    params = {'lvol_name': lvol_name, 'lvol_priority_class': lvol_priority_class}
    return client.call('bdev_lvol_set_priority_class', params)

def bdev_lvol_snapshot(client, lvol_name, snapshot_name):
    """Capture a snapshot of the current state of a logical volume.

    Args:
        lvol_name: logical volume to create a snapshot from
        snapshot_name: name for the newly created snapshot

    Returns:
        Name of created logical volume snapshot.
    """
    params = {
        'lvol_name': lvol_name,
        'snapshot_name': snapshot_name
    }
    return client.call('bdev_lvol_snapshot', params)


def bdev_lvol_clone(client, snapshot_name, clone_name):
    """Create a logical volume based on a snapshot.

    Args:
        snapshot_name: snapshot to clone
        clone_name: name of logical volume to create

    Returns:
        Name of created logical volume clone.
    """
    params = {
        'snapshot_name': snapshot_name,
        'clone_name': clone_name
    }
    return client.call('bdev_lvol_clone', params)

def bdev_lvol_snapshot_register(client, lvol_name, snapshot_name, registered_uuid, blobid):
    """Register a snapshot of the current state of a logical volume.

    Args:
        lvol_name: logical volume to create a snapshot from
        snapshot_name: name for the newly created snapshot

    Returns:
        Name of registered logical volume snapshot.
    """
    if not registered_uuid:
        raise ValueError("registered_uuid must be specified")
    if not blobid:
        raise ValueError("blobid must be specified")
    
    params = {
        'lvol_name': lvol_name,
        'snapshot_name': snapshot_name,
        'registered_uuid': registered_uuid,
        'blobid': blobid
    }
    return client.call('bdev_lvol_snapshot_register', params)

def bdev_lvol_clone_register(client, snapshot_name, clone_name, registered_uuid, blobid):
    """Register a logical volume based on a snapshot.

    Args:
        snapshot_name: snapshot to clone
        clone_name: name of logical volume to create

    Returns:
        Name of registered logical volume clone.
    """
    if not registered_uuid:
        raise ValueError("registered_uuid must be specified")
    if not blobid:
        raise ValueError("blobid must be specified")
    params = {
        'snapshot_name': snapshot_name,
        'clone_name': clone_name,
        'registered_uuid': registered_uuid,
        'blobid': blobid
    }
    return client.call('bdev_lvol_clone_register', params)

def bdev_lvol_clone_bdev(client, bdev, lvs_name, clone_name):
    """Create a logical volume based on a snapshot.

    Regardless of whether the bdev is specified by name or UUID, the bdev UUID
    will be stored in the logical volume's metadata for use while the lvolstore
    is loading. For this reason, it is important that the bdev chosen has a
    static UUID.

    Args:
        bdev: bdev to clone; must not be an lvol in same lvstore as clone
        lvs_name: name of logical volume store to use
        clone_name: name of logical volume to create

    Returns:
        Name of created logical volume clone.
    """
    params = {
        'bdev': bdev,
        'lvs_name': lvs_name,
        'clone_name': clone_name
    }
    return client.call('bdev_lvol_clone_bdev', params)


def bdev_lvol_rename(client, old_name, new_name):
    """Rename a logical volume.

    Args:
        old_name: existing logical volume name
        new_name: new logical volume name
    """
    params = {
        'old_name': old_name,
        'new_name': new_name
    }
    return client.call('bdev_lvol_rename', params)


def bdev_lvol_resize(client, name, size_in_mib):
    """Resize a logical volume.

    Args:
        name: name of logical volume to resize
        size_in_mib: desired size of logical volume in MiB (will be rounded up to a multiple of cluster size)
    """
    params = {
        'name': name,
        'size_in_mib': size_in_mib,
    }
    return client.call('bdev_lvol_resize', params)


def bdev_lvol_set_read_only(client, name):
    """Mark logical volume as read only.

    Args:
        name: name of logical volume to set as read only
    """
    params = {
        'name': name,
    }
    return client.call('bdev_lvol_set_read_only', params)


def bdev_lvol_delete(client, name, sync=False, special_delete=False):
    """Destroy a logical volume.

    Args:
        name: name of logical volume to destroy
    """
    params = {
        'name': name,
        'sync': sync,
        'special_delete': special_delete
    }
    return client.call('bdev_lvol_delete', params)

def bdev_lvol_get_lvol_delete_status(client, name):
    """Destroy status for a logical volume.

    Args:
        name: name of logical volume to check destroy status
    """
    params = {
        'name': name,
    }
    return client.call('bdev_lvol_get_lvol_delete_status', params)


def bdev_lvol_inflate(client, name):
    """Inflate a logical volume.

    Args:
        name: name of logical volume to inflate
    """
    params = {
        'name': name,
    }
    return client.call('bdev_lvol_inflate', params)


def bdev_lvol_decouple_parent(client, name):
    """Decouple parent of a logical volume.

    Args:
        name: name of logical volume to decouple parent
    """
    params = {
        'name': name,
    }
    return client.call('bdev_lvol_decouple_parent', params)


def bdev_lvol_start_shallow_copy(client, src_lvol_name, dst_bdev_name):
    """Start a shallow copy of an lvol over a given bdev. The status of the operation
    can be obtained with bdev_lvol_check_shallow_copy

    Args:
        src_lvol_name: name of lvol to create a copy from
        bdev_name: name of the bdev that acts as destination for the copy
    """
    params = {
        'src_lvol_name': src_lvol_name,
        'dst_bdev_name': dst_bdev_name
    }
    return client.call('bdev_lvol_start_shallow_copy', params)


def bdev_lvol_check_shallow_copy(client, operation_id):
    """Get shallow copy status

    Args:
        operation_id: operation identifier
    """
    params = {
        'operation_id': operation_id
    }
    return client.call('bdev_lvol_check_shallow_copy', params)


def bdev_lvol_set_parent(client, lvol_name, snapshot_name):
    """Set the parent snapshot of a lvol

    Args:
        lvol_name: name of the lvol to set parent of
        snapshot_name: name of the snapshot to become parent of lvol
    """
    params = {
        'lvol_name': lvol_name,
        'parent_name': snapshot_name
    }
    return client.call('bdev_lvol_set_parent', params)


def bdev_lvol_set_parent_bdev(client, lvol_name, esnap_name):
    """Set the parent external snapshot of a lvol

    Args:
        lvol_name: name of the lvol to set parent of
        esnap_name: name of the external snapshot to become parent of lvol
    """
    params = {
        'lvol_name': lvol_name,
        'parent_name': esnap_name
    }
    return client.call('bdev_lvol_set_parent_bdev', params)


def bdev_lvol_delete_lvstore(client, uuid=None, lvs_name=None):
    """Destroy a logical volume store.

    Args:
        uuid: UUID of logical volume store to destroy (optional)
        lvs_name: name of logical volume store to destroy (optional)

    Either uuid or lvs_name must be specified, but not both.
    """
    if (uuid and lvs_name) or (not uuid and not lvs_name):
        raise ValueError("Exactly one of uuid or lvs_name must be specified")

    params = {}
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name
    return client.call('bdev_lvol_delete_lvstore', params)

def bdev_lvol_cleanup_lvstore(client, uuid=None, lvs_name=None):
    """Cleanup a logical volume store.

    Args:
        uuid: UUID of logical volume store to cleanup (optional)
        lvs_name: name of logical volume store to cleanup (optional)

    Either uuid or lvs_name must be specified, but not both.
    """
    if (uuid and lvs_name) or (not uuid and not lvs_name):
        raise ValueError("Exactly one of uuid or lvs_name must be specified")

    params = {}
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name
    return client.call('bdev_lvol_cleanup_lvstore', params)


def bdev_lvol_get_lvstores(client, uuid=None, lvs_name=None):
    """List logical volume stores.

    Args:
        uuid: UUID of logical volume store to retrieve information about (optional)
        lvs_name: name of logical volume store to retrieve information about (optional)

    Either uuid or lvs_name may be specified, but not both.
    If both uuid and lvs_name are omitted, information about all logical volume stores is returned.
    """
    if (uuid and lvs_name):
        raise ValueError("Exactly one of uuid or lvs_name may be specified")
    params = {}
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name
    return client.call('bdev_lvol_get_lvstores', params)

def bdev_lvol_set_lvs_opts(client, uuid=None, lvs_name=None, groupid=0, subsystem_port=0, hublvol_port=0, role=None):
    """Set group id for lvolstore.

    Args:
        uuid: UUID of logical volume store to retrieve information about (optional)
        lvs_name: name of logical volume store to retrieve information about (optional)
        groupid: number of group id
        subsystem_port: port for subsystem
        hublvol_port: port for hub lvol
        role: role of the lvolstore

    Either uuid or lvs_name may be specified, but not both.
    If both uuid and lvs_name are omitted, information about all logical volume stores is returned.
    """
    if (uuid and lvs_name):
        raise ValueError("Exactly one of uuid or lvs_name may be specified")
    if (not groupid):
        raise ValueError("groupid must be specified")
    if role not in ("primary", "secondary", "tertiary"):
        raise ValueError("role must be primary, secondary, or tertiary")
     
    params = {'groupid': groupid, 'subsystem_port': subsystem_port, 'hublvol_port': hublvol_port, 'role': role}
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name
    return client.call('bdev_lvol_set_lvs_opts', params)

def bdev_lvol_set_lvs_signal(client, uuid=None, lvs_name=None):
    """Set signal for lvolstore.

    Args:
        uuid: UUID of logical volume store to retrieve information about (optional)
        lvs_name: name of logical volume store to retrieve information about (optional)
        
    Either uuid or lvs_name may be specified, but not both.
    If both uuid and lvs_name are omitted, information about all logical volume stores is returned.
    """
    if (uuid and lvs_name):
        raise ValueError("Exactly one of uuid or lvs_name may be specified")
     
    params = {}
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name
    return client.call('bdev_lvol_set_lvs_signal', params)

def bdev_lvol_create_poller_group(client, cpu_mask=None):
    """create poller group for lvolstores.

    Args:
        cpu_mask: mask of cpu cores to create thread for poller group in case of replicate and migrate
        
    Either uuid or lvs_name may be specified, but not both.
    If both uuid and lvs_name are omitted, information about all logical volume stores is returned.
    """
    if not cpu_mask:
        raise ValueError("cpu mask must be specified")
     
    params = {'cpu_mask': cpu_mask}    
    return client.call('bdev_lvol_create_poller_group', params)

def bdev_lvol_connect_hublvol(client, uuid=None, lvs_name=None, remote_bdev=''):
    """Connect to the hub lvol.

    Args:
        uuid: UUID of logical volume store to retrieve information about (optional)
        lvs_name: name of logical volume store to retrieve information about (optional)
        remote_bdev: name of remote bdev
        
    Either uuid or lvs_name may be specified, but not both.
    If both uuid and lvs_name are omitted, information about all logical volume stores is returned.
    """
    if (uuid and lvs_name):
        raise ValueError("Exactly one of uuid or lvs_name may be specified")

    if (not remote_bdev):
         raise ValueError("remote bdev name must be specified")
     
    params = {'remote_bdev': remote_bdev}
    if uuid:
        params['uuid'] = uuid
    if lvs_name:
        params['lvs_name'] = lvs_name
    return client.call('bdev_lvol_connect_hublvol', params)

def bdev_lvol_get_lvols(client, lvs_uuid=None, lvs_name=None):
    """List logical volumes

    Args:
        lvs_uuid: Only show volumes in the logical volume store with this UUID (optional)
        lvs_name: Only show volumes in the logical volume store with this name (optional)

    Either lvs_uuid or lvs_name may be specified, but not both.
    If both lvs_uuid and lvs_name are omitted, information about volumes in all
    logical volume stores is returned.
    """
    if (lvs_uuid and lvs_name):
        raise ValueError("Exactly one of uuid or lvs_name may be specified")
    params = {}
    if lvs_uuid:
        params['lvs_uuid'] = lvs_uuid
    if lvs_name:
        params['lvs_name'] = lvs_name
    return client.call('bdev_lvol_get_lvols', params)


def bdev_lvol_resv_create(client, lvs_name):
    """Create the reservation lvol of an lvol store, on the lvol store's leader.

    Args:
        lvs_name: name of the lvol store

    Returns:
        Name, uuid, blob id and map id of the reservation lvol. If it already exists,
        the call fails with -EEXIST and names the existing lvol.
    """
    return client.call('bdev_lvol_resv_create', {'lvs_name': lvs_name})


def bdev_lvol_resv_register(client, lvs_name, uuid, blob_id):
    """Open the reservation lvol on a node that is not the leader.

    Args:
        lvs_name: name of the lvol store
        uuid: uuid of the reservation lvol, as bdev_lvol_resv_create returned it
        blob_id: blob id of the reservation lvol, as bdev_lvol_resv_create returned it

    Returns:
        Name, uuid, blob id and map id of the reservation lvol. If it is already
        registered, the call fails with -EEXIST.
    """
    return client.call('bdev_lvol_resv_register',
                       {'lvs_name': lvs_name, 'uuid': uuid, 'blob_id': blob_id})


def bdev_lvol_resv_activate(client, lvs_name):
    """On the leader: write every lvol's reservation state held in memory into the
    reservation lvol and mark it active. Fails with -EEXIST if already active.

    Args:
        lvs_name: name of the lvol store
    """
    return client.call('bdev_lvol_resv_activate', {'lvs_name': lvs_name})


def bdev_lvol_resv_start_poller(client, lvs_name):
    """On a node that is not the leader: load every lvol's reservation state from the
    reservation lvol and start polling it. Fails with -EAGAIN before the leader
    activated it, and with -EEXIST if it polls already.

    Args:
        lvs_name: name of the lvol store
    """
    return client.call('bdev_lvol_resv_start_poller', {'lvs_name': lvs_name})


def bdev_lvol_resv_get_status(client, lvs_name=None):
    """The reservation lvol of one lvol store, or of every lvol store, as this node
    sees it: role, active, polling, generations, queued writes and the lease.

    Args:
        lvs_name: name of the lvol store (optional)
    """
    params = {}
    if lvs_name:
        params['lvs_name'] = lvs_name
    return client.call('bdev_lvol_resv_get_status', params)


def bdev_lvol_resv_get_slot(client, lvol_name):
    """An lvol's reservation slot as it is on storage, decoded, and the generation
    this node holds in memory.

    Args:
        lvol_name: name of the lvol bdev
    """
    return client.call('bdev_lvol_resv_get_slot', {'lvol_name': lvol_name})
