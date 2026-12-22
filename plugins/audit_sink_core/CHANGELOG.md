# Changelog

## 0.2.1 (2026-12-22)

### Bug fixes

- retry timeouts and hang-ups on TLS connections (a864678)


## 0.2.0 (2026-12-21)

### Features

- add syslog, https and otlp sinks with Splunk and Elastic presets (f187a76)

### Bug fixes

- hold OTLP batches with rejected records and refuse bare ? or # in preset URLs (d504f76)
- refuse to load on a platform older than SDK ABI 2 (7843ccf)
- check bulk answers, fall back on connect timeouts, quote no receiver text (f5c5741)
- pin connections, bound syslog writes and keep event content out of errors (5bccdc0)

### Dependencies

- hegemony-audit-sink-sdk 0.2.0


## 0.1.0 (2026-12-11)

### Features

- add the audit sink plugin contract and repository tooling (5382f60)

### Bug fixes

- ship py.typed and reject non-finite retry delays (a88271c)

### Dependencies

- hegemony-audit-sink-sdk 0.1.0
