# Backup

Encrypted, deduplicated Linux backups to append-only object storage. One Go binary
provides the client and a small S3-compatible server.

- Git stores readable snapshot metadata and history.
- Encrypted packs go to one or more mirrors: native filesystem storage, `backup server`,
  AWS S3, or Cloudflare R2.
- Each successful revision is complete on at least one individual mirror, including
  enough metadata to recover without the primary Git service.
- Restore verifies selected content before publishing files. Repair relocates healthy
  bytes to new immutable keys; it never overwrites old objects.

## Build

Requires Linux 5.8+, Go 1.27+, Git 2.36+ with SHA-256 support, and Libsodium headers.

```sh
make
# equivalently: make build
```

Metadata hosting uses the latest
[git-remote-aws](https://github.com/nathants/git-remote-aws).

## Prepare and back up

Initialization is local only. It neither contacts remotes nor publishes a revision.

```sh
./backup init --root /data
cat /private/keys/alice.public > /data/.backup/.publickeys
# Edit /data/.backup/ignore and configure /data/.backup-config.
./backup add --root /data
./backup diff --root /data
./backup commit --root /data
```

`add`, `replan`, `pull`, `commit`, `verify`, `restore`, `sync`, `recover` (including
`--list`), and both `repair` commands report phases and available counters on stderr.
Long waits emit a roughly five-second heartbeat; "still running" is not evidence
of forward progress or durable completion. Progress is best-effort: a failed sink
is disabled without changing the operation's result, and stderr and disk logging
fail independently. Errors writing mandatory warnings or final results still fail
the command. Stdout retains the command results.

Every command also records its stdout/stderr in private JSON Lines files under
`~/.backup-logs/`, labeled with time, run ID, command, and output stream.
Logs rotate daily; files last written more than 14 days ago are removed on the
next invocation or daily rollover. There is no byte cap. Disk-logging failures
warn on stderr without changing the command's result. Logs contain paths and
results, but no additional argument/environment dump; treat them as private
local diagnostics, not a durable audit trail.

`add`, `replan`, `diff`, and `find` use validated local metadata without contacting
the primary Git remote. `restore`, `verify`, and `sync` also use local metadata;
their mirror access and decryption requirements remain. With one authoritative
writer, routine backup preparation needs no pull or primary credentials.

Use `backup pull` explicitly when the local metadata needs updating. It fetches,
validates, and fast-forwards only, refusing dirty metadata or any pending transaction.
It never merges, discards edits, or rebases a plan. Pull is unavailable before first
publication; `commit` publishes a new repository instead.

Before loading large staged catalogs or capturing/uploading content, `commit`
checks primary access and the pending publication base without fetching objects.
Supply the intended credentials and region yourself. Failed access or a stale base
leaves the plan intact; no credentials are discovered or loaded by backup on your
behalf beyond the configured transport's normal credential sources. Publication
still requires the real fast-forward push and its confirmation. An unattempted
publication requires its expected base; uncertain publication retains validated
reconciliation and safe retry. No-pending-work commits and mirror finalization after
a confirmed push do not need primary access. A pending plan still needs the startup
check even if capture later finds no changes. Out-of-band primary state loss or
rollback is an operational recovery incident; this is not a guarantee against direct
AWS mutations or total evidence loss. The helper may reconstruct a missing pointer
from compatible retained manifests; see [Primary metadata access](docs/design.md#primary-metadata-access).

Both repair commands select from validated local history. Metadata repair also uses
the local HEAD's recipient policy, proving publication without adopting a newer
primary tip or rewriting the checkout. Data repair refuses a stale unpublished base
while preserving staging; only publication of its own repair commit advances HEAD.
Use explicit pull to adopt newer primary history after resolving pending work.
Pull recipient changes published elsewhere before generating fresh repair ciphertext.

`add` fixes the selected paths; `commit` captures their current content. Git ignore
rules apply even outside repositories. Incomplete Git metadata produces a warning
and pattern-only matching, without tracked-file exceptions. Non-ignored untracked
work is included. The backup ignore file contains Go regular expressions, not Git
patterns.

Source permission denials skip the affected file, symlink, or directory subtree
with a warning; broken and outside-root symlinks are also skipped. Review add's
warnings and skip counts before committing: omitted paths are absent from the new
snapshot. Permissions are never changed automatically. Ignore-policy, metadata,
and staging failures still stop the operation.

Configure the trusted remote and mirrors before the first commit. Fields below are
separated by literal tabs; credentials stay in local AWS shared-credential profiles.

```text
git-remote	aws://metadata-bucket+dynamodb-table/repository
branch	main
mirror	local	backup-server	s3://backup-bucket/repository	https://backup.example:8443	us-east-1	backup-profile	/etc/backup/ca.pem
```

For a native ext4 destination, follow [filesystem mirrors](docs/filesystem-mirrors.md)
for explicit `mirror-init`, store identity, mount binding, and configuration. It
needs no server or object-store credential; the Git primary is still mandatory.

Public recipient chains live in `.backup/.publickeys`. New encryption uses each
recipient's newest generation; retain historical private generations for old data.
See [key management](docs/key-management.md) for generation, rotation, and on-demand
secret loading. Storage credentials and encryption keys are separate.

## Verify and restore

```sh
export GIT_REMOTE_AWS_SECRETKEY_FILE=/private/keys/alice.secret
./backup verify --root /data --minimum-mirrors 1
./backup restore --root /data --target /safe/restore '^\./' HEAD
```

Protocol `verify` checks object availability, checksums, and declared metadata-chain
relationships without downloading encrypted bodies. It does not prove that an
unfamiliar historical bundle reconstructs its claimed Git revision. A false manifest
can mask a missing genuine edge in this audit, but cannot destroy an existing healthy
immutable chain. Retain external revision anchors and periodically exercise actual
metadata recovery, which decrypts/imports bundles and rejects false representations.

Native filesystem verification reads and hashes local ciphertext. `verify --full`
also decrypts and verifies every catalog pack and reconstructs the selected metadata
tip; it requires eligible secrets and counts only filesystem mirrors.

Pending publication is stricter: verification and finalization require the exact
metadata representation recorded in the transaction. `repair metadata` can validate,
publish, and atomically adopt a replacement for that pending edge. A completion-ledger
commit ID alone never authorizes discarding pending staging. No additional keys or
permanent local provenance database are needed for restore.

An intact local checkout can verify and restore while the primary metadata service
is unavailable. If the checkout is also lost, follow
[recovery and restore](docs/recovery-restore.md). Recovery reconstructs metadata;
restore reconstructs files.

## Boundaries

Each repository has one authoritative writer. Mirrors are append-only and grow
without garbage collection. Cloud deployments must pass their immutability contracts
before production use; successful uploads alone do not establish ransomware resistance.
Filesystem mirrors are an explicit exception: backup never replaces published objects,
but a compromised user with direct filesystem write access can overwrite or delete them.

This is a content archive, not a full system image: regular-file content, permissions,
modification times, and in-root symlink topology are preserved. Ownership, ACLs,
xattrs, special files, and empty directories are not.

Keep the restore destination exclusively controlled. Use operator-enforced resource
limits for potentially malicious backups, including metadata recovery and listing.

## Development

Checks require the real sibling `../git-remote-aws` checkout and Python 3.8+.
Cloud-resource tests additionally require the explicit scratch-account guards.

```sh
make check  # lint, coverage, race detector, vet
make fuzz
```

See [design and operations](docs/design.md) for the storage format, invariants, deployment
contracts, and production acceptance gates. The separate
[Git-primary contract](docs/git-primary-contract.md) tests helper interoperability.
