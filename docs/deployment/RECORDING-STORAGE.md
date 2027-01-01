# Where session recordings are kept

With Compose, session recordings go to the SeaweedFS of the stack, on the
host's disk. This page moves them to an S3 bucket of your own, with
Community as with Enterprise. There are two ways:

| | From the console | With the `bastionos` command |
|---|---|---|
| Who | an administrator of the installation | root on the host |
| Restart | none, no session is cut | the gateways restart |
| Reach | every host of the installation, Helm included | one host at a time |
| The bundled storage | stays, running | is stopped |

With Helm the installation's own bucket is already yours:
`externalServices.s3`.

## From the console

*Settings > Recordings*
([ADR-0166](../adr/0166-recording-storage-from-the-console.md)). Seeing it
needs `installation:system:read`, changing it `installation:system:write`.

1. Choose **S3 bucket** and give its address, name and keys
   ([what to answer](#what-to-answer), [rights](#rights)). For a private
   authority, paste its certificate.
2. **Test** writes, reads back and deletes a test object. **Save** does the
   same first, and changes nothing if the bucket refuses.
3. The next recordings go to the bucket. Sessions in progress go on, and
   are sent there when they end.

The recordings already made stay where they are and can still be replayed.
**Move here** copies them to the bucket, checks each copy (size and
SHA-256), then deletes the former one. It runs in the background, can be
stopped, and waits when a storage does not answer. A former copy that could
not be deleted is counted on the page and tried again by another move.

**The installation's storage** goes back to the former one, in the same way.
Several buckets may hold recordings at the same time: each recording knows
its own. Keep a former bucket and its keys valid as long as it holds some.

- The secret key is sealed by OpenBao and never shown again. Changing the
  address or the access key asks for it again.
- The console's choice comes before the command's:
  `bastionos recordings storage` only changes the installation's own
  storage, and says so.
- The [retention](RECORDING-RETENTION.md) and the erasure of a history apply
  to every storage.
- Do not move between two buckets that replicate each other: the deletion of
  the former copy could be replicated onto the new one. Turn the replication
  off first.
- Backups do not hold the recordings of a bucket ([below](#backups)).

## With the command

```sh
sudo bastionos recordings storage s3
```

The command asks for the bucket and its keys, then:

1. writes, reads back and deletes a test object. If the bucket refuses,
   nothing is changed;
2. asks for a confirmation: **the gateways restart, open sessions end**;
3. copies the recordings already made, while the sessions go on;
4. switches the services to the bucket, and goes back to the previous
   storage if they do not start;
5. copies what was recorded meanwhile, then removes the SeaweedFS
   container.

If a copy stops halfway, run the command again: it goes on where it
stopped. The setting survives `bastionos apply` and `bastionos upgrade`.

The old volume stays on the disk. Replay an old session from the console,
then free it with the command that is printed
(`docker volume rm bastionos_seaweedfs-data`).

### What to answer

| Question | AWS S3 | Oracle Cloud (OCI) | Another S3-compatible store |
|---|---|---|---|
| Endpoint | empty | `https://<namespace>.compat.objectstorage.<region>.oraclecloud.com` | its `https://` address |
| Region | the bucket's | the bucket's, such as `eu-zurich-1` | often `us-east-1` |
| Keys | access key of an IAM user | *Customer Secret Key* of a user | access key and secret key |

- The bucket must exist; BastionOS does not create it.
- Only `https://` is accepted. For a private authority, give its
  certificate: `--ca-file ca.pem`.
- The control plane and the gateways reach the bucket directly, not
  through an HTTP proxy.

### Rights

On the bucket: `s3:ListBucket`. On its objects: `s3:PutObject`,
`s3:GetObject`, `s3:DeleteObject`, `s3:AbortMultipartUpload`.

On a bucket with **versioning**, erasing the history of a deleted asset
([INVENTORY](../features/INVENTORY.md#deleting-an-asset)) also needs
`s3:ListBucketVersions` on the bucket, and `s3:GetObjectVersion` and
`s3:DeleteObjectVersion` on its objects. Without them nothing is erased, and
the *History erasure* task shows the error. With Object Lock, add
`s3:GetObjectRetention` and `s3:GetObjectLegalHold`.

Without `s3:DeleteObject` recordings are stored and replayed, but a
[retention](RECORDING-RETENTION.md) cannot purge them; the command says so
and goes on. Keep the bucket private. Recordings are encrypted before they
leave the gateway, with keys only your OpenBao can open: **a bucket without
its OpenBao cannot be replayed**, so keep backing OpenBao up.

### Without a terminal

```sh
sudo env BASTION_INSTALL_YES=1 \
  BASTION_RECORDINGS_S3_ENDPOINT=https://s3.example.com \
  BASTION_RECORDINGS_S3_REGION=us-east-1 \
  BASTION_RECORDINGS_S3_BUCKET=bastion-recordings \
  BASTION_RECORDINGS_S3_PREFIX= \
  bastionos recordings storage s3 --access-key-file ak --secret-key-file sk
```

`BASTION_RECORDINGS_S3_PATH_STYLE` is `true` with an endpoint and `false`
for AWS, unless you set it.

## What stays on the host

- **The sessions in progress.** A session is written to an encrypted file
  on the host while it runs. The file goes to the bucket when the session
  ends, then is removed.
- **What the bucket cannot take.** If the bucket is out of reach, the
  encrypted files wait on the host and are sent when it is back. After 24
  hours (`BASTION_RECORDING_UPLOAD_PATIENCE`) a recording is reported as
  failed and its file is kept. Leave some disk space for this.

If a gateway starts while its DNS server does not answer, it refuses
connections until the name of the bucket can be looked up: it must know the
bucket's address to keep users from reaching it as a target
([ADR-0119](../adr/0119-target-address-guard.md)).

## Other commands

| Command | Effect |
|---|---|
| `bastionos recordings storage` | shows the storage in use |
| `bastionos recordings storage test` | tests the bucket again |
| `bastionos recordings storage s3 --access-key-file ak --secret-key-file sk` | changes the keys |
| `bastionos recordings storage s3 --no-copy` | leaves the existing recordings where they are; they can no longer be replayed unless you copy them yourself |
| `bastionos recordings storage local` | back to the bundled storage; the recordings are copied back, and nothing is removed from the bucket |

To move from one bucket to another, copy the `recordings/` folder with your
provider's tools, then run `storage s3 --no-copy` with the new bucket.

## Backups

The bucket is yours, so `bastionos backup` no longer contains the
recordings: use your provider's versioning or replication. After a restore
on a new machine, run `bastionos recordings storage s3 --no-copy` with the
same bucket.

## High availability

- **Everything included**: run the command on each full host, with the same
  bucket. The witness holds no recording.
- **Your own services** (`BASTION_HA_S3_ENDPOINT`): recordings already go to
  your bucket, and this command refuses to run.
