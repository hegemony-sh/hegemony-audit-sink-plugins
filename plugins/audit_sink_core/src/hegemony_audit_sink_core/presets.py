# SPDX-FileCopyrightText: 2026 Rexonix s.r.o.
# SPDX-FileContributor: Jakub Trávník <jakub.travnik@gmail.com>
#
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Splunk HEC and Elastic presets: fewer fields, rewritten onto the ``https`` sink."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from ._common import TLS_CLIENT_FIELDS, config_bool, config_str, secret_ref_field


def _base_url(config: dict[str, Any]) -> str:
    url = config_str(config, "url").rstrip("/")
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("'url' must be an https:// URL")
    if parts.path or parts.query or parts.fragment:
        raise ValueError("'url' is the server's base address, without a path or query")
    return url


def _tls(config: dict[str, Any]) -> dict[str, Any]:
    return {key: config[key] for key in TLS_CLIENT_FIELDS if config.get(key)}


SPLUNK_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "url": {
            "type": "string",
            "title": "HEC URL",
            "description": "Base address of the HTTP Event Collector, e.g. https://splunk:8088",
        },
        "token": secret_ref_field("HEC token", "The HEC token, as a secret reference"),
        "index": {
            "type": "string",
            "title": "Index",
            "description": "Leave empty for the token's default",
        },
        "sourcetype": {
            "type": "string",
            "title": "Source type",
            "default": "hegemony:audit",
        },
        "source": {"type": "string", "title": "Source", "default": "hegemony"},
        "gzip": {"type": "boolean", "title": "Compress", "default": True},
        **TLS_CLIENT_FIELDS,
    },
    "required": ["url", "token"],
}


def splunk_hec_config(config: dict[str, Any]) -> dict[str, Any]:
    return {
        "url": _base_url(config) + "/services/collector/event",
        "token": config.get("token"),
        "auth_header": "Authorization",
        "token_prefix": "Splunk",
        "envelope": "splunk_hec",
        "gzip": config_bool(config, "gzip", True),
        "index": config_str(config, "index"),
        "source": config_str(config, "source", "hegemony"),
        "sourcetype": config_str(config, "sourcetype", "hegemony:audit"),
        **_tls(config),
    }


ELASTIC_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "url": {
            "type": "string",
            "title": "Elasticsearch URL",
            "description": "Base address of the cluster, e.g. https://elastic:9200",
        },
        "api_key": secret_ref_field(
            "API key", "The encoded API key (id:key in base64), as a secret reference"
        ),
        "index": {
            "type": "string",
            "title": "Data stream or index",
            "default": "logs-hegemony.audit-default",
        },
        "gzip": {"type": "boolean", "title": "Compress", "default": True},
        **TLS_CLIENT_FIELDS,
    },
    "required": ["url", "api_key"],
}


def elastic_config(config: dict[str, Any]) -> dict[str, Any]:
    index = config_str(config, "index", "logs-hegemony.audit-default")
    if not index or index != index.lower() or any(ch in index for ch in ' "*\\/<>|,#?'):
        raise ValueError("'index' must be a lower-case Elasticsearch name without spaces")
    return {
        "url": _base_url(config) + "/_bulk",
        "token": config.get("api_key"),
        "auth_header": "Authorization",
        "token_prefix": "ApiKey",
        "envelope": "elastic_bulk",
        "gzip": config_bool(config, "gzip", True),
        "index": index,
        **_tls(config),
    }
