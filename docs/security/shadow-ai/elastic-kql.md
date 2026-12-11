# Elastic Security KQL: Shadow AI Detection Rules

KQL filters documents. It does not aggregate fields or express ordered event sequences. Use custom query rules for single-event matches, threshold rules for counts, ES|QL for aggregations and EQL for sequences.

Validate all fields and data values in Discover before deployment. DLP/CASB field names below are proposed normalized fields.

## SAI-001: Access to unapproved public AI
**Type:** Custom query. **Severity:** Medium.

```kql
event.dataset: "panw.panos"
and panw.panos.type: "THREAT"
and panw.panos.sub_type: "url"
and url.domain: (
  "chatgpt.com" or "openai.com" or
  "claude.ai" or "anthropic.com" or
  "gemini.google.com" or "deepseek.com" or
  "perplexity.ai" or "poe.com" or
  "huggingface.co" or "grok.com" or "x.ai"
)
```

Confirm allow/block action fields and add the allow condition only after verifying actual events.

## SAI-002: Repeated access to unapproved AI
**Type:** Threshold. **Severity:** Medium.

Filter:

```kql
event.dataset: "panw.panos"
and panw.panos.type: "THREAT"
and panw.panos.sub_type: "url"
and url.domain: (
  "chatgpt.com" or "claude.ai" or "gemini.google.com" or
  "deepseek.com" or "perplexity.ai"
)
```

Threshold configuration:
- Group by: `panw.panos.source.ip`, `panw.panos.source.user`, `url.domain`
- Threshold: 11
- Interval: 5 minutes
- Look-back: 30 minutes

Confirm group-by fields are populated. Threshold counts documents, not necessarily unique visits or sessions.

## SAI-003: File upload to unapproved AI
**Type:** Custom query. **Severity:** High. **Source:** SWG/CASB/DLP.

```kql
event.action: "file_upload"
and destination.domain: (
  "chatgpt.com" or "claude.ai" or "gemini.google.com" or
  "deepseek.com" or "perplexity.ai"
)
```

Map explicit vendor upload evidence to `event.action`. HTTP POST alone is insufficient.

## SAI-004: Large outbound transfer to AI
**Type:** Custom query for one large session; use ES|QL for cumulative volume. **Severity:** High.

```kql
event.dataset: "panw.panos"
and panw.panos.type: "TRAFFIC"
and destination.domain: (
  "chatgpt.com" or "claude.ai" or "gemini.google.com" or
  "deepseek.com" or "perplexity.ai"
)
and source.bytes > 10485760
```

This filters a single event exceeding 10 MiB; it does not sum multiple sessions. Confirm `source.bytes` is client-to-server bytes.

## SAI-005: Sensitive information uploaded to public AI
**Type:** Custom query. **Severity:** Critical.

```kql
event.category: "dlp"
and event.action: "file_upload"
and labels.data_classification: (
  "Confidential" or "Restricted" or "Highly Confidential"
)
and destination.domain: (
  "chatgpt.com" or "claude.ai" or "gemini.google.com" or
  "deepseek.com" or "perplexity.ai"
)
```

## SAI-006: Credentials/API keys submitted to AI
**Type:** Custom query. **Severity:** Critical.

```kql
event.category: "dlp"
and event.action: "file_upload"
and labels.sensitive_data_type: (
  "API_KEY" or "PASSWORD" or "ACCESS_TOKEN" or
  "PRIVATE_KEY" or "SECRET"
)
and destination.domain: (
  "chatgpt.com" or "claude.ai" or "gemini.google.com" or
  "deepseek.com" or "perplexity.ai"
)
```

Never include matched secret values in alerts.

## SAI-007: Multiple sensitive uploads to public AI
**Type:** Threshold. **Severity:** Critical.

Filter:

```kql
event.category: "dlp"
and event.action: "file_upload"
and labels.data_classification: (
  "Confidential" or "Restricted" or "Highly Confidential"
)
and destination.domain: (
  "chatgpt.com" or "claude.ai" or "gemini.google.com" or
  "deepseek.com" or "perplexity.ai"
)
```

Threshold configuration:
- Group by: `user.name`, `host.id`, `destination.domain`
- Threshold: 4
- Interval: 5 minutes
- Look-back: 15 minutes

Deduplicate DLP events by upload transaction ID before using event count as upload count.

## SAI-008: Unapproved AI access by privileged user
**Type:** Custom query. **Severity:** High. Requires identity enrichment.

```kql
event.dataset: "panw.panos"
and panw.panos.type: "THREAT"
and panw.panos.sub_type: "url"
and user.is_privileged: true
and url.domain: (
  "chatgpt.com" or "claude.ai" or "gemini.google.com" or
  "deepseek.com" or "perplexity.ai"
)
```

`user.is_privileged` is a proposed enrichment field. Populate it from AD/Entra ID.

## SAI-009: AI access followed by suspicious endpoint activity
**Type:** EQL sequence, not KQL.

Use the EQL sequence in elastic-esql.md. KQL can filter endpoint events but cannot establish ordered events on the same endpoint within a time window.

Endpoint-only hunting filter:

```kql
event.category: "process"
and event.type: "start"
and process.name: ("7z.exe" or "rar.exe" or "powershell.exe")
```

This is not independently a high-confidence alert.

## SAI-010: OAuth consent to unapproved AI application
**Type:** Custom query. **Severity:** High. Requires normalized identity audit fields.

```kql
event.action: "oauth_consent_granted"
and labels.application_approved: false
```

Validate Entra ID mappings, app publisher, consent type and requested scopes before production.

## KQL implementation reminders
- Custom query rules match documents.
- Threshold rules count matching documents per group in the configured time window.
- KQL cannot sum bytes across events.
- KQL cannot establish ordered event sequences.
- Use ES|QL for aggregation and EQL for event sequencing.
- Validate field mappings and approved-AI exceptions before activation.
