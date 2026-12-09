# QuestDB backup and restore

This repository uses the QuestDB open-source checkpoint procedure: `CHECKPOINT CREATE`, copy the complete server root while the checkpoint is active, then `CHECKPOINT RELEASE`. Restore uses the same major QuestDB version, replaces the server root, creates an empty `_restore` trigger file, and starts QuestDB. QuestDB removes the trigger after a successful restore.

The Helm chart uses the `questdb/questdb` image, REST, PostgreSQL-wire and ILP ports, and persistent volumes on the deploying organisation's premises.

## Scope and safety

- The scripts operate on a Helm release in a Kubernetes namespace; they are not Compose backup tools. The chart annotates the QuestDB PVC with `helm.sh/resource-policy: keep` so Helm uninstall does not delete the volume by default.
- The scripts back up only the chart's embedded QuestDB Service and volume. When `config.questdbUrl` points at an external QuestDB installation, the backup script refuses to run; use that installation's own backup procedure.
- All chart Services are `ClusterIP`. There is no Ingress, NodePort or LoadBalancer exposure.
- Backup archives contain the complete QuestDB root. Treat them as internal data and store them under the deploying organisation's normal data-protection controls.
- Restoring replaces the whole QuestDB root for the target release. Use a release/namespace intended for restore validation or disaster recovery, never a release with data you mean to keep.
- No partner data, credentials or external cluster is required for the local drill.

## Commands

Create a backup:

```sh
scripts/questdb-backup.sh \
  --release secanod-event-store \
  --namespace secanod \
  --output questdb-backup.tar
```

Restore it:

```sh
scripts/questdb-restore.sh \
  --release secanod-event-store \
  --namespace secanod \
  --backup questdb-backup.tar
```

Both scripts accept `--kubeconfig FILE`. They discover the release's API, ingest, QuestDB and PVC objects through the chart labels.

Backup details:

1. Uses an application pod from the same immutable application image to execute the checkpoint SQL against the release's QuestDB Service.
2. Verifies that `checkpoint_status()` reports `in_progress`.
3. Streams `tar` of `/var/lib/questdb` from the live QuestDB pod, including `db`, `snapshot` and the other root entries. QuestDB checkpoint copies are online copies, so GNU tar status 1 (a file changed while being read) is recorded and accepted; tar status 2 or a missing completion marker fails the backup.
4. Releases the checkpoint even when the copy fails, verifies that the archive is non-empty, readable and contains `./db/`, then moves it atomically to the requested output path.

Restore details:

1. Verifies the archive locally before touching the release.
2. Scales API, ingest and QuestDB to zero and waits for their pods to terminate. This prevents a second writer from mounting the volume and prevents ingest from refilling tables during the drill.
3. Starts a temporary root-owned helper pod which mounts only the release's QuestDB PVC.
4. Empties the root, extracts the archive, restores uid/gid `10001` ownership and touches `_restore`.
5. Deletes the helper before starting QuestDB, waits for QuestDB, verifies that `_restore` was consumed, and scales API and ingest back to their previous replica counts.

If restore fails midway, the script deliberately does not guess whether the volume is valid; inspect the release before scaling anything manually.

## Local end-to-end drill

`scripts/e2e-helm.sh` is the executable regression test. It:

1. Builds the local application image.
2. Creates an isolated throwaway Docker network and kind cluster named `secanod-event-store-helm-e2e` with a temporary kubeconfig; it refuses pre-existing objects with those names.
3. Pins the kind API server to `127.0.0.1:19120` and exits when that authorized local port is occupied.
4. Installs the chart, replays only the synthetic fixtures already in this repository and waits for exact alert IDs.
5. Runs the backup script, writes a post-backup sentinel alert, runs the restore script, verifies the exact pre-backup alert set, and verifies that the sentinel is gone.
6. Deletes the release, kind cluster, network and temporary directory it created.

Requirements: Docker, `helm`, `kubectl`, `kind`, `python3` and `tar`. Run:

```sh
scripts/e2e-helm.sh
```

The drill skips with a clear message when a required tool or the authorized port is unavailable. Set `HELM_E2E_REQUIRED=1` to make those conditions fail instead; CI uses that mode.
