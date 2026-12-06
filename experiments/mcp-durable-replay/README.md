# Generic native MCP durable replay screen

This bounded experiment asks whether a disposable resource can resume the same
source-owned operation after its process dies without forgetting current
revocation or resource-incarnation state. The file named `op.json` is the actual
operation effect and its complete bound identity. There is no separate external
side effect or receipt database.

## Exact reuse and treatments

The public source donor is
`SemperSupra/mcp-projection@afce4f136219c2570f193136b1ea84a8ea1ab7a7`, file
`experiments/mcp-revocation-race/fixture.py`, Git blob
`b1f73b7099744c744ab407f2a0105c8ffe699cd7`. The adapter verifies its exact blob
before importing it and reuses the donor's MCP handler, canonical encoding,
current-authority check, and create-only file-effect semantics.

Both treatments receive the same existing-directory reopen adapter. The
original entrypoint cannot reopen an existing case unmodified, so this is not
represented as an unmodified whole-application comparison. The `original-reopen`
treatment uses the donor's actual `Cell.execute`, with four exact deterministic
crash hooks inserted. It retains the donor's existing persisted final-file replay
protection. The baseline authority state starts again with its original
in-memory defaults; stale native state on disk is independently observed.

The `restored` candidate loads and validates the persisted authority before every
operation, including replay. It validates complete final-file identity and
preserves conflicting or malformed evidence. An exact owned temporary file may
be resumed only while the matching final effect is absent and current authority
allows the request. An exact published effect is replayed without publication;
its matching orphan may be removed. Missing/corrupt state returns `HOLD_STATE`;
unusable or mismatched custody returns `HOLD_CUSTODY`. Hold is distinct from
successful recovery and from an HTTP/resource error.

A native atomic file effect already provides the necessary common scope here.
Adding a second database would introduce a new dual-write boundary. File and
directory synchronization are explicit, but the experiment only kills processes;
it does not simulate or qualify power loss, filesystem corruption recovery,
concurrent hostile writers, adversarial path replacement, multiple resource
processes, or distributed storage.

## Declared cases

Each of the two treatments executes the same 20 cases in a fresh directory:
nominal create; exact replay after restart; crashes before temporary creation,
after temporary-file fsync, after final link, and before response; conflicting
payload, wrong context and wrong principal after restart; revoked replay and new
operation after restart; old-incarnation replay, new-incarnation conflict and
fresh operation after replacement; missing state; corrupt state; corrupt target;
mismatched orphan; two simultaneous retries; unrelated fresh operation after
restart.

The crash hook publishes a marker and stops the entire child with `SIGSTOP`.
The parent independently observes `/proc` stopped state, issues `SIGKILL`, reaps
the exact PID, inventories the directory, and starts a fresh process. For paired
retries, a resource-side barrier requires both request handlers to arrive before
either continues. Original and candidate cases preserve any expected baseline
failure; a baseline HTTP 500 is a resource failure, never a successful denial.

Two unrelated read resources remain available before the write-resource crash,
while it is stopped, and after restart. The hosted probe uses the pinned real
Agentgateway image, the original public ES256 test issuer and sessionless MCP
client, and three upstream endpoints. Local `--direct-local` runs are explicitly
unauthenticated preflights and cannot establish gateway acceptance.

## Evidence and limits

`probe.py` emits raw request/response fields, crash/PID receipts, state bytes,
all final and temporary filenames/content/hashes, inode/link counts, current
native events, and unrelated read observations. `validate.py` independently
scores the fixed expectations. The workflow retains source receipts, image ID,
results, validation and cleanup, while deleting ephemeral keys and fixture state.

Only a single source-owned file effect with exclusive directory custody is in
scope. Missing or externally deleted final effects cannot be inferred from a
missing file once that custody assumption fails. Retention/tombstones, provider
side effects, cryptographic direct-origin authorization, identity-broker bindings,
hard execution deadlines, tenant integration and production acceptance remain
outside this experiment. A held result must not be blindly repeated against an
external system.

## Run

The PR workflow uses standard public AMD64/ARM64 jobs, at most ten minutes each,
with exact public donor and image pins. It requires no secrets. It launches only
disposable loopback endpoints and records process/port cleanup.

For an already prepared local fixture environment:

```sh
python3 experiments/mcp-durable-replay/probe.py result.json --donor /exact/public/fixture.py --direct-local
python3 experiments/mcp-durable-replay/validate.py result.json validation.json --allow-direct
```

This is a draft qualification fixture, not a production service or a release.
