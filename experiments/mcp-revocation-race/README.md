# Native MCP in-flight revocation experiment

This disposable synthetic experiment reuses a digest-pinned real Agentgateway,
the public ES256 test issuer and sessionless MCP client at
`SemperSupra/agent-dispatch@d72223407f0bcab79360c96d6872d18255f6f1d4`, and the
unchanged read resources/configuration from
`SemperSupra/mcp-projection@bc4556df0d3846f8ac99b354cb2c1f5f31ca2fe2`.
Only the synthetic write resource is extended.

## Question and treatments

Can a current grant check be invalidated while a request is in flight, and can
resource-owned serialization stop a stale request from creating a file after
revocation has committed and been acknowledged?

The cached treatment checks authority on admission and uses that prior decision
after a controlled pause. The serialized treatment also checks the current
grant, grant generation, and resource incarnation while holding the same lock
used by the resource's revoke, regrant and replacement operations. It keeps
that lock through the create-only hard-link publication. Both treatments use
real local filesystem effects and the same fixed synthetic identity bindings.

Fourteen cases run for each treatment on each architecture: nominal creation;
revoke before effect; revoke/regrant before effect (ABA); incarnation replacement
before effect; effect before revoke; exact, conflicting, wrong-context,
wrong-principal, revoked and replaced-resource replay; valid current generation
after regrant; valid current incarnation with a fresh operation; and concurrent
exact replay. Separate requests verify gateway edge denials, scoped read
availability and the relationship between discovery and current invocation.

Native thread events control the interleavings. A revoke request is logged
before acquiring the shared lock; a committed revoke is logged after the state
change. The inverse-order case proves effect publication precedes revoke commit
when the effect already holds the lock. Event ordering is checked directly;
timeouts only bound failures. No race conclusion depends on a timed sleep.

The probe collects raw results, native event order, resource-reported files and
an independent filesystem enumeration. A separately authored validator scores
explicit outcome and effect-count expectations. The three stale-effect cases
must falsify the cached treatment while the serialized treatment denies them.
The positive controls prevent blanket denial from passing.

## Scope

This qualifies only a single resource process in a disposable loopback cell.
The control endpoint is trusted test instrumentation and has no production
authentication. Resource principal/context fields are checked against fixed
route bindings; they do not establish direct-origin cryptographic authorization.
The state file and event record are not a crash-safe transaction with the file
effect. There is no power-loss, restart, durable audit, distributed fencing,
remote provider, live tenant, production credential or hard time-fence claim.
An operation name reused after a resource replacement can conflict with its old
file; this safe over-denial remains outside the recovery envelope.

Read resources and gateway configuration retain their existing mechanisms.
This is a test adapter, not a production authority service or broker. Synthetic
tokens and private issuer keys are created only in the temporary cell and are
excluded from uploaded evidence. The workflow removes its gateway, resources
and temporary state on exit.

`probe.py --direct-local` is an explicitly unauthenticated local preflight.
It does not exercise Agentgateway, skips edge checks and cannot satisfy the
default gateway qualification validator.
