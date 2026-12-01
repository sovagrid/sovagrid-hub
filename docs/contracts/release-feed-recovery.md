# Signed update status and reviewed recovery

Status: additive contract, implemented by the corresponding Hub, root helper and Web changes. Availability depends on the installed server package.

All endpoints require an unrestricted Hub administrator. Mutation also uses the existing same-origin check, one-operation lock, account audit and final session recheck. JSON is never cached. No caller-supplied command, URL, path, archive or signing key is accepted.

## Status

`GET /api/v1/release-feed` retains its existing fields, including subscription `enabled`, timer state, installed manifest, anti-replay ledger and `state_revision`. The ledger describes accepted feed metadata, not proof that its version was installed.

New servers may add `operation`:

| Field | Type | Meaning |
| --- | --- | --- |
| `state` | string | `idle`, `armed`, `deferred_busy`, `applied`, `expired`, `needs_attention` or `failed` |
| `updated_at` | integer or null | Unix seconds UTC of the recorded operation; null when no operation is recorded |
| `error` | string or null | Bounded allowlisted machine code; never raw subprocess output, paths, credentials or exception text |
| `retry_available` | boolean | A local, exact previously accepted target can be reviewed again; freshness and signature are still rechecked on retry |

An absent field means the older server does not expose operation health or reviewed retry. A working subscription/timer must not be presented as proof of a successful installation. `failed`, `expired` and `needs_attention` must be visible to the administrator even while the subscription is enabled.

The root CLI retains its legacy field set for `status`, including the revision that covers recovery state. New Hub requests `status --include-operation`. It falls back to legacy status only for an exact `ARGS` refusal from an older helper; unsafe or invalid operation files fail closed. An unsupported `retry` returns `RETRY_UNAVAILABLE`.

`state_revision` includes operation/recovery state, so a change between review and mutation invalidates confirmation.

## Reviewed retry

`POST /api/v1/release-feed/retry` accepts exactly:

```json
{"expected_state": "<64 lowercase hex characters from GET status>"}
```

The body limit remains 256 bytes. Success returns HTTP 200 with a fresh status in the same shape as GET, only after the fixed installed helper confirms that the candidate was armed. It means scheduled, not installed. The UI presents an explicit confirmation naming that distinction and does not retry an uncertain request automatically.

The root helper must require an enabled subscription and no existing candidate policy. It must revalidate the current signed feed, time bounds, trusted key, installed layout and current source manifest. A consumed sequence may be retried only when a durable root-owned attempt record matches the complete release tuple previously accepted before arming: sequence, version, source/target manifests, archive hash and size, plus the same trusted key. The fresh signed entry must match exactly. The anti-replay ledger is never reset, decreased or bypassed for another archive. Automatic polling must not retry a consumed release.

Refuse retries with missing or inconsistent proof, changed source/layout/key, active policy, stale confirmation, expired/invalid feed or unsafe state files. Older failed attempts without durable target proof require a newer signed release or the existing verified manual update flow; they are not guessed from a version string.

Proof and bounded feed health are root-owned `0600` files under `/var/lib/sovagrid`, outside the installed source tree. Normal polling never rearms a consumed sequence. Re-enabling a disabled subscription may accept an exact proven entry to restore discovery, but requires a separate reviewed retry to rearm it.

Relevant errors retain the `{ "error": "CODE" }` shape: 400 invalid request, 401/403 account denial, 409 `STATE_CHANGED`, `RETRY_NOT_AVAILABLE` or `CANDIDATE_ACTIVE`, and 503 `FEED_UNAVAILABLE`, `UNCONFIGURED_TRUST`, `TIMER_UNAVAILABLE` or `RETRY_UNAVAILABLE`. An unsupported helper/Hub must fail closed, never return a synthetic success.

## Compatibility and rollout

1. Publish this contract independently; existing clients and servers continue unchanged.
2. Extend the Hub validator/client to accept both legacy status and the bounded optional operation object, and wire the fixed retry action with real refusal behavior.
3. Ship the root attempt/status/retry implementation and Web confirmation in the same reviewed server package. Web hides retry on legacy status and ignores additive fields it does not use.

No database migration, new account privilege or arbitrary execution API is introduced.
