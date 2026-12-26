# Codex binding diagnostics

Optional local diagnostics connect bridge ingress to a native worker result.
Capture stays off unless an evaluator explicitly creates a valid, unexpired
private v2 marker. Capture cannot supply native authority or an approval.

## Start a local capture

Run the packaged `codex_plugin_scanner/_native/hol-guard-runtime` executable
on macOS or Linux.

```sh
hol-guard-runtime codex-binding-capture init "$guard_home" "$run_id" "$expires_at"
```

Supply an existing absolute Guard home with private ownership and permissions,
a unique run ID and a Unix expiry timestamp within one hour. The command prints
session metadata with the run ID, key ID, expiry and limits. The key stays in the
marker. Refusal exits with an error, including when a marker already exists.
Interrupted creation can leave a private partial marker.

Pass optional `max-records` and `max-bytes` arguments after the expiry to use
smaller limits.

The marker is `diagnostics/codex-binding-capture.v2.json`. Keep the directory
private with mode `0700` and marker with mode `0600`. The marker contains the
random per-run key. Do not log, serialize or export the marker or session.

Default limits are 128 records and 64 KiB of output per run; configured limits
cannot exceed these caps. Payload fingerprinting also has a 64 KiB canonical
input limit, a maximum depth of 64 and a 4,096-node limit. Smaller configured
record and byte limits apply to local joins too. Invalid, expired, unsupported
or unavailable capture state records nothing.

Writers retry an occupied file lock for up to 20 ms, then abandon that row.
Capture is best effort: an unmatched side can reflect contention, limits or
capture failure. It does not prove that the corresponding hook did not run.

The Rust runtime records native captures while draining the hook evidence queue,
after the receipt has passed validation. Each capture accepts up to 64 KiB each
of payload and receipt JSON. The drain limits the time it spends starting
captures on each page. The hook response does not wait for capture file I/O.

The evidence drain checks for the private marker before attempting native
capture.
Bridge capture is synchronous and consumes the existing hook budget. The lock
retry bound does not bound filesystem calls or total hook delivery time.
Neither capture route proves that every hook was recorded or meets a host
latency target. A missing row remains ambiguous.

## Verify locally

Pass the local capture JSONL file to the runtime on standard input. The runtime
reads the private marker and prints the join verdict as JSON.

```sh
hol-guard-runtime codex-binding-capture join "$guard_home" --stdin < "$capture_jsonl"
```

V2 rows contain domain-separated HMAC fingerprints and a row MAC. Native
receipt fields are sealed with AES-GCM; the local join authenticates and opens
them before using the existing native receipt validator. Missing, wrong or
expired keys, mixed runs, modified rows and invalid receipts cannot bind.
Legacy v1 rows are rejected; they are not migrated or used as a fallback.

Keep marker and JSONL files local. Rows still contain bounded run and tool-use
identifiers. Share only reviewed, redacted aggregate results. A diagnostic
`bound` result describes local continuity; it does not supply native authority,
prove installed-host execution or replace an independently verified receipt.
