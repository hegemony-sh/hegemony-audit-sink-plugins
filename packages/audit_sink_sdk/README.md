<!--
SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>

SPDX-License-Identifier: AGPL-3.0-or-later
-->

# hegemony-audit-sink-sdk

The plugin contract for **Hegemony audit sinks**: wheels that send Hegemony's
audit entries to an outside system. It has no dependencies outside the Python
standard library. The contract is `0.x` and may change in a minor release.

A plugin depends only on this package and exposes a `register(registry)`
callable under the `hegemony.audit_sinks` entry-point group:

```toml
[project]
dependencies = ["hegemony-audit-sink-sdk>=0.1,<0.2"]

[project.entry-points."hegemony.audit_sinks"]
my_sink = "my_sink:register"
```

## A sink

```python
from hegemony_audit_sink_sdk import (
    AuditEventBatch,
    AuditSinkContext,
    AuditSinkPluginRegistry,
    BatchAck,
    EventFormat,
    PermanentDeliveryError,
    RetryableDeliveryError,
)


async def send_batch(ctx: AuditSinkContext, batch: AuditEventBatch) -> BatchAck:
    host, port = ctx.config["host"], ctx.config["port"]
    addresses = await ctx.services.resolve_destination(host, port)
    tls = await ctx.services.ssl_context()
    # Connect to one of `addresses`; keep `host` for TLS (server_hostname / SNI).
    token = await ctx.services.resolve_secret_ref(ctx.config["token"], source="audit_sink.my_sink")
    ...  # send batch.events[i].body; never log the token or a body
    # Return what the receiver confirmed, from the start of the batch:
    return BatchAck(accepted=len(batch.events))


def register(registry: AuditSinkPluginRegistry) -> None:
    registry.register_sink_type(
        sink_type="my_sink",
        display_name="My sink",
        description="Send audit events to My Collector.",
        formats={EventFormat.HEGEMONY_JSON},
        send_batch=send_batch,
        config_schema={
            "type": "object",
            "required": ["host", "port", "token"],
            "properties": {
                "host": {"type": "string"},
                "port": {"type": "integer"},
                "token": {"type": "string", "title": "Token (secret reference)"},
            },
        },
    )
```

## Rules a sink follows

- **Report only what the receiver confirmed.** `BatchAck(accepted=n)` means the
  first `n` events of the batch are delivered. The platform resends the rest,
  so order is kept. Never acknowledge an event the receiver did not accept.
- **Classify failures.** Raise `RetryableDeliveryError` for a timeout, reset,
  HTTP 429 or 5xx (with `retry_after` when the receiver names one), and
  `PermanentDeliveryError` for refused credentials, an untrusted certificate or
  a rejected format. Both take `accepted=` for partial progress. Any other
  exception counts as retryable. The platform never drops an event either way.
- **Send `body` as the event.** The platform has already formatted, redacted
  and minimised it. Do not parse or change it.
- **Use the injected services.** Resolve secrets, build TLS contexts and check
  destinations only through `ctx.services`. Do not read environment variables
  or files for credentials.
- **Keep secrets and bodies out of logs and error messages.**

## API reference

| Interface | Purpose |
| --- | --- |
| `AuditSinkPluginRegistry.register_sink_type` | Register a transport: identity, `formats`, `send_batch`, optional `check`, `config_schema`, batch limits |
| `AuditSinkPluginRegistry.register_preset` | Register a friendly type over a base type with a pure `build_config` |
| `SendBatchFn` | `await send_batch(ctx, batch)` returns a `BatchAck` or raises a `DeliveryError` |
| `CheckFn` | `await check(ctx)` checks reachability and credentials without delivering an event |
| `AuditEvent` | `id`, `seq`, `time`, `event_type`, `severity` (RFC 5424), `body` |
| `AuditEventBatch` | Consecutive events, their `format` and `content_type` |
| `EventFormat` | `hegemony.v1`, `cloudevents.v1`, `ocsf`, `ecs`, `cef` |
| `AuditSinkServices` | `resolve_secret_ref`, `validate_secret_ref`, `ssl_context`, `resolve_destination` (and the deprecated `check_destination`) |

`SDK_ABI_VERSION` is bumped only on an incompatible contract change; the
platform passes its own as `registry.api_version`.
