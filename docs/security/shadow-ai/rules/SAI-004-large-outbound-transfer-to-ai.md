# SAI-004: Large Outbound Transfer to AI

## Description
Detect unusually large outbound data transfers from an internal endpoint or user to a destination identified as an AI application. This rule is intended as a network-behaviour signal that helps identify possible data movement to AI services.

PAN-OS Traffic logs and NetFlow can show connection metadata and byte counts, but they cannot by themselves prove that the transferred bytes were files, prompts, or sensitive information. Treat this alert as a triage lead, not a confirmed exfiltration finding.

## Severity
**High**

Escalate to Critical only when corroborated by DLP/CASB evidence of sensitive content, a confirmed unauthorized upload, or other strong evidence of data exfiltration. Tune thresholds by application, user role, business unit, and normal usage patterns.

## Required telemetry and normalized fields
Preferred sources: PAN-OS Traffic, NetFlow, and optionally SWG / CASB for application identification.

Normalize:
- `@timestamp`, `event.dataset`, `event.action`, `event.outcome`
- `source.ip`, `source.port`, `destination.ip`, `destination.port`
- `destination.domain` or `url.domain`, `destination.bytes`, `source.bytes`
- `network.bytes`, `network.direction`, `network.transport`
- `user.name`, `host.name`, `observer.name`
- `network.application` or vendor App-ID
- `shadow_ai.destination_app`, `shadow_ai.destination_status`
- Session ID / flow ID where available

Confirm byte direction for the source product. Some products report bytes sent and received from the firewall's perspective; others report client-to-server and server-to-client bytes. Map the internal-to-external upload direction correctly before deploying thresholds.

## ArcSight ESM: tree-style conditions

Build the rule as an AND group:

1. **Source**
   - Device Vendor / Product is PAN-OS or approved NetFlow source.
   - Event is a traffic / flow / session event.
2. **Connection outcome**
   - Session end / allowed / successful according to the source's event semantics.
   - Exclude denied, reset, incomplete, and failed sessions from the successful-transfer rule. Consider a separate rule for repeated blocked attempts.
3. **Direction**
   - Internal source to external destination.
   - Source IP belongs to internal address space.
   - Destination is outside approved internal ranges.
4. **AI destination**
   - Destination FQDN, application ID, or enrichment result matches the AI application inventory.
   - Destination status is unapproved or unknown according to policy.
5. **Volume**
   - Outbound bytes exceed the tuned per-session threshold OR the rolling aggregate exceeds the per-user / host threshold.
   - Use the field that represents bytes sent from the internal client to the external service, not total bidirectional bytes.
6. **Exclusions**
   - Exclude approved AI services, sanctioned integrations, backup / update traffic, and documented high-volume business workflows.

Tree outline:

```text
AND
├── OR: source is PAN-OS Traffic / NetFlow
├── AND: session is allowed / completed
├── AND: source is internal AND destination is external
├── AND: destination resolves to AI application inventory
├── AND: destination is unapproved / unknown
├── AND: outbound bytes exceed tuned threshold
└── NOT: approved application / known high-volume exception
```

## Aggregation
Use both per-session and rolling-window analysis.

Suggested starting values for tuning, not universal thresholds:
- Per-session: outbound bytes greater than 50 MB.
- Rolling window: outbound bytes greater than 100 MB per user + host + AI destination in 15 minutes.
- Alert suppression: one alert per user + host + destination over 15 minutes, while preserving all contributing flow records.

For environments with routine large uploads, establish baselines by AI application and user role. Consider a percentile-based baseline (for example, alert above the 99th percentile for that destination and user cohort) rather than a fixed threshold.

Group by:
- `user.name`
- `host.name` or `source.ip`
- AI destination application / FQDN
- Destination IP only as a secondary key, since cloud IPs can be shared and change frequently.

## Elastic implementation: ES|QL or KQL?

**Recommended: ES|QL.** This rule depends on summing outbound bytes over a time window and grouping by user, host, and destination. ES|QL supports that aggregation in one query. KQL can filter individual flow events, but cannot calculate a rolling sum by itself. A KQL implementation therefore needs a separate threshold rule with the correct byte field and group-by fields.

### ES|QL query template

This example assumes `destination.bytes` represents bytes sent from the internal client to the external AI service. Validate that semantic against your PAN-OS / NetFlow parser before use.

```esql
FROM logs-panw.panos-*, logs-netflow.*
| WHERE @timestamp >= NOW() - 15 minutes
  AND shadow_ai.destination_app IS NOT NULL
  AND shadow_ai.destination_status IN ("unapproved", "unknown")
  AND network.direction == "outbound"
  AND event.outcome == "success"
| STATS
    outbound_bytes = SUM(destination.bytes),
    flow_count = COUNT(*),
    first_seen = MIN(@timestamp),
    last_seen = MAX(@timestamp),
    destination_ips = VALUES(destination.ip)
  BY user.name, host.name, shadow_ai.destination_app
| WHERE outbound_bytes > 104857600
| SORT outbound_bytes DESC
```

If your source does not populate `event.outcome`, replace it with a validated session-end / allow condition. If `destination.bytes` is not the client-to-server byte count in your mapping, replace it with the normalized outbound-byte field. Do not use `network.bytes` until you have confirmed whether it is directional or bidirectional.

### KQL filter alternative

```kql
(event.dataset : "panw.panos" or event.dataset : "netflow") and
shadow_ai.destination_app : * and
(shadow_ai.destination_status : "unapproved" or shadow_ai.destination_status : "unknown") and
network.direction : "outbound" and
event.outcome : "success"
```

For KQL, configure a threshold rule that sums the normalized outbound byte field over 15 minutes and groups by user, host, and AI destination. If the selected Elastic threshold-rule configuration cannot sum a numeric field, use ES|QL instead. A KQL filter alone does not detect a large aggregate.

## Actions to create the rule

1. Verify PAN-OS Traffic / NetFlow ingestion, event semantics, and byte-direction mapping.
2. Enrich destination domains and application IDs using URL Filtering, App-ID, DNS, SWG, or CASB data. Maintain approved / unapproved AI application lists.
3. Normalize outbound bytes, network direction, user, host, destination application, and session outcome.
4. Baseline normal outbound volumes for at least one representative business cycle.
5. In Elastic Security, create an ES|QL detection rule with a 15-minute look-back and an appropriate execution interval. Start with the suggested threshold only as a test value.
6. Configure alert suppression by user, host, and AI destination. Keep the underlying flow events available for analysis.
7. In ArcSight, create an active rule using the tree conditions and rolling aggregation. Use the actual parsed byte field and confirm whether aggregation is per session or across sessions.
8. Test with controlled benign transfers to an approved test endpoint and a controlled unapproved test destination. Verify that upload direction and byte counts are correct.
9. Tune thresholds and exceptions with the client, then enable production alerting.

## Investigation steps

1. Confirm that the event represents an allowed, completed outbound session.
2. Verify the internal source IP, endpoint, hostname, logged-in user, and whether the endpoint is managed.
3. Confirm the destination AI service using FQDN, App-ID, DNS, SNI / URL telemetry, and CASB enrichment. Do not rely on destination IP alone.
4. Validate the byte direction and calculate the actual client-to-server volume across all contributing sessions.
5. Determine whether the volume is one session or many sessions, and identify the first and last observed times.
6. Search DLP / CASB / SWG logs for file-upload transactions, file names, hashes, content classifications, and policy actions during the same period.
7. Review endpoint activity for file staging, archive creation, browser uploads, command-line transfer tools, and unusual process execution.
8. Check whether the user or business unit has an approved AI use case or routine workflow that explains the transfer.
9. Search for similar activity from the same user, host, destination, and other endpoints.
10. If corroborated as unauthorized data movement, follow the client's incident response process: preserve logs, block the destination or upload where approved, and coordinate endpoint containment.
11. Record the evidence and clearly distinguish observed network volume from confirmed file or sensitive-data exfiltration.

## Tuning and validation notes
- A large transfer is not automatically exfiltration.
- Total bidirectional bytes are not equivalent to outbound bytes.
- Cloud hosting IPs may be shared by unrelated services.
- Use DLP / CASB to confirm file and content details.
- Tune thresholds against real business traffic before enabling high-priority notifications.
