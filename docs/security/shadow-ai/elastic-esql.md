# Elastic Security ES|QL: Shadow AI Detection Rules

These are implementation templates. Validate index patterns, field mappings, field types and event values in Discover before deployment.

## Data assumptions
The Elastic Palo Alto integration commonly provides `event.dataset`, `panw.panos.type`, `panw.panos.sub_type`, PAN-OS source fields, ECS fields and byte counters. Confirm exact fields for the installed integration version. URL Filtering and Traffic are separate log types; Traffic may not contain `url.domain`. Enrich Traffic with DNS/SWG data when domain-level correlation is required.

Replace `logs-panw.panos-*` with the actual data stream. DLP/CASB fields below are proposed normalized fields, not universal vendor defaults.

## SAI-001: Access to unapproved AI
**Severity:** Medium. **Schedule:** 5m; look-back 6m.

```sql
FROM logs-panw.panos-*
| WHERE event.dataset == "panw.panos"
| WHERE panw.panos.type == "THREAT"
| WHERE panw.panos.sub_type == "url"
| WHERE url.domain IN (
  "chatgpt.com", "openai.com", "claude.ai", "anthropic.com",
  "gemini.google.com", "deepseek.com", "perplexity.ai",
  "poe.com", "huggingface.co", "grok.com", "x.ai"
)
| KEEP @timestamp, event.action, event.outcome,
  panw.panos.source.ip, panw.panos.source.user,
  source.ip, user.name, url.domain, url.original,
  panw.panos.network.application, panw.panos.device_name
| SORT @timestamp DESC
```

Confirm the actual subtype and allow action fields. Add allow filtering only after inspecting real documents.

## SAI-002: Repeated AI access
**Severity:** Medium. **Schedule:** 5m; look-back 30m.

```sql
FROM logs-panw.panos-*
| WHERE event.dataset == "panw.panos"
| WHERE panw.panos.type == "THREAT"
| WHERE panw.panos.sub_type == "url"
| WHERE url.domain IN (
  "chatgpt.com", "claude.ai", "gemini.google.com",
  "deepseek.com", "perplexity.ai"
)
| STATS access_events = COUNT(*)
  BY panw.panos.source.ip, panw.panos.source.user, url.domain
| WHERE access_events > 10
```

Configure the rule look-back to 30 minutes. Tune overlapping windows and alert suppression.

## SAI-003: File upload to unapproved AI
**Severity:** High. **Source:** SWG/CASB/DLP.

```sql
FROM logs-*
| WHERE event.action == "file_upload"
| WHERE destination.domain IN (
  "chatgpt.com", "claude.ai", "gemini.google.com",
  "deepseek.com", "perplexity.ai"
)
| KEEP @timestamp, event.action, user.name, source.ip,
  destination.domain, file.name, file.extension, file.size,
  event.provider, event.dataset
| SORT @timestamp DESC
```

Map an explicit upload event to `event.action`; HTTP POST alone is not proof of upload.

## SAI-004: Large outbound transfer
**Severity:** High. **Initial threshold:** 10 MiB in 10m.

```sql
FROM logs-panw.panos-*
| WHERE event.dataset == "panw.panos"
| WHERE panw.panos.type == "TRAFFIC"
| WHERE destination.domain IN (
  "chatgpt.com", "claude.ai", "gemini.google.com",
  "deepseek.com", "perplexity.ai"
)
| STATS outbound_bytes = SUM(source.bytes),
  sessions = COUNT(*)
  BY panw.panos.source.ip, panw.panos.source.user, destination.domain
| WHERE outbound_bytes > 10485760
```

Set look-back to 10 minutes. Confirm `source.bytes` is populated and represents client-to-server bytes. If Traffic lacks destination domain, enrich it or use a validated application/destination strategy. Do not label bidirectional `network.bytes` as outbound.

## SAI-005: Sensitive information upload
**Severity:** Critical. **Source:** DLP/CASB.

```sql
FROM logs-*
| WHERE event.category == "dlp"
| WHERE event.action == "file_upload"
| WHERE labels.data_classification IN (
  "Confidential", "Restricted", "Highly Confidential"
)
| WHERE destination.domain IN (
  "chatgpt.com", "claude.ai", "gemini.google.com",
  "deepseek.com", "perplexity.ai"
)
| KEEP @timestamp, user.name, source.ip, host.id,
  destination.domain, labels.data_classification,
  labels.dlp_policy, labels.sensitive_data_type,
  file.name, event.id, event.dataset
| SORT @timestamp DESC
```

Normalize vendor-specific DLP fields before use. Do not retain sensitive payloads in alert documents.

## SAI-006: Credentials/API keys submitted to AI
**Severity:** Critical.

```sql
FROM logs-*
| WHERE event.category == "dlp"
| WHERE event.action == "file_upload"
| WHERE labels.sensitive_data_type IN (
  "API_KEY", "PASSWORD", "ACCESS_TOKEN", "PRIVATE_KEY", "SECRET"
)
| WHERE destination.domain IN (
  "chatgpt.com", "claude.ai", "gemini.google.com",
  "deepseek.com", "perplexity.ai"
)
| KEEP @timestamp, user.name, source.ip, host.id,
  destination.domain, labels.sensitive_data_type,
  labels.dlp_policy, event.id, event.dataset
| SORT @timestamp DESC
```

Alert on type and policy ID only, never the matched secret value.

## SAI-007: Multiple sensitive uploads
**Severity:** Critical. **Threshold:** more than 3 distinct uploads in 15m.

```sql
FROM logs-*
| WHERE event.category == "dlp"
| WHERE event.action == "file_upload"
| WHERE labels.data_classification IN (
  "Confidential", "Restricted", "Highly Confidential"
)
| WHERE destination.domain IN (
  "chatgpt.com", "claude.ai", "gemini.google.com",
  "deepseek.com", "perplexity.ai"
)
| STATS upload_events = COUNT(*)
  BY user.name, host.id, source.ip, destination.domain
| WHERE upload_events > 3
```

Set look-back to 15 minutes. Deduplicate on transaction ID upstream.

## SAI-008: Privileged user AI access
**Severity:** High. Enrich identity with a boolean `user.is_privileged`.

```sql
FROM logs-panw.panos-*
| WHERE event.dataset == "panw.panos"
| WHERE panw.panos.type == "THREAT"
| WHERE panw.panos.sub_type == "url"
| WHERE url.domain IN (
  "chatgpt.com", "claude.ai", "gemini.google.com",
  "deepseek.com", "perplexity.ai"
)
| WHERE user.is_privileged == true
| KEEP @timestamp, user.name, user.is_privileged,
  panw.panos.source.ip, url.domain, event.action
| SORT @timestamp DESC
```

Populate the boolean from an authoritative identity source; do not assume a cross-index join.

## SAI-009: AI access followed by suspicious endpoint activity
**Rule type:** EQL sequence; this is not an ES|QL aggregation rule.

```eql
sequence by host.id, user.name with maxspan=15m
  [any where
    event.category == "network" and
    destination.domain in (
      "chatgpt.com", "claude.ai", "gemini.google.com",
      "deepseek.com", "perplexity.ai"
    )]
  [any where
    event.category == "file" and
    event.type in ("creation", "change") and
    file.extension in ("zip", "7z", "rar")
  ]
```

This is a hunting starting point. Archive creation is common; improve fidelity with EDR detections for bulk file reads, staging directories, suspicious command lines and process ancestry. Correlate on stable host ID and user.

## SAI-010: OAuth consent to unapproved AI application
**Severity:** High. Proposed normalized audit fields.

```sql
FROM logs-*
| WHERE event.action == "oauth_consent_granted"
| WHERE labels.application_approved == false
| KEEP @timestamp, user.name, source.ip,
  azure.application.id, service.name,
  labels.oauth.scopes, event.dataset, event.id
| SORT @timestamp DESC
```

Validate Entra ID integration mappings, consent type, publisher and scope semantics.

## Scheduling guidance

| Rule | Look-back | Interval |
|---|---:|---:|
| SAI-001 | 6m | 5m |
| SAI-002 | 30m | 5m |
| SAI-003 | 6m | 5m |
| SAI-004 | 10m | 5m |
| SAI-005 | 6m | 5m |
| SAI-006 | 6m | 5m |
| SAI-007 | 15m | 5m |
| SAI-008 | 6m | 5m |
| SAI-009 | 15m | 5m |
| SAI-010 | 6m | 5m |

Overlapping look-back windows can repeat aggregate alerts. Configure suppression and test late-arriving events.
