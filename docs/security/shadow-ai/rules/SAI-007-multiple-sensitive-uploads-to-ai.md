# SAI-007: Multiple Sensitive Uploads to AI

## Description
Detect a pattern where a user or endpoint uploads multiple files classified as sensitive to an AI application within a defined period. This rule is designed to identify repeated or bulk movement of restricted information that may be missed when each upload is assessed as an isolated event.

Use DLP / CASB events as the authoritative evidence for both upload and content classification. The rule should count distinct files or distinct upload transactions, not duplicate log records for the same file.

## Severity
**Critical**

Use Critical when multiple successful uploads of restricted / highly confidential data to an unapproved AI service are confirmed. Use High when uploads were blocked, classification is lower, or the number of distinct files is below the confirmed bulk-transfer threshold. Escalate based on volume, data sensitivity, and business impact.

## Required telemetry and normalized fields
Preferred sources: DLP and CASB. SWG can provide destination and session context.

Normalize:
- `@timestamp`, `event.dataset`, `event.action`, `event.outcome`
- `user.name`, `user.id`, `host.name`, `host.id`
- `shadow_ai.destination_app`, `shadow_ai.destination_status`
- `shadow_ai.transfer_type` = `file_upload`
- `file.name`, `file.hash.sha256`, `file.size`
- `data_classification`, `dlp.match_type`, `rule.id`
- Transaction / session ID and upload outcome
- `shadow_ai.upload_id` or a stable file / transaction identifier

A distinct upload should be identified by transaction ID or file hash plus transaction ID. If neither is available, use the best available file identifier and document the limitation. Do not count duplicated events as separate files.

## ArcSight ESM: tree-style conditions

Build the rule as an AND group with aggregation:

1. **Inspection source**
   - Device Vendor / Product is approved DLP or CASB.
   - Event represents a file upload and content-inspection result.
2. **Successful upload**
   - Transfer type is file upload.
   - Outcome is successful / completed.
3. **AI destination**
   - Destination matches the AI application inventory.
   - Destination status is unapproved or prohibited.
4. **Sensitive content**
   - DLP classification is in the restricted / confidential / regulated list.
   - OR policy ID matches the maintained high-risk data-protection policy list.
5. **Aggregation**
   - Count distinct upload transactions or file hashes.
   - Group by user + host + AI destination.
   - Trigger when the distinct upload count meets or exceeds the threshold in the rolling window.
6. **Exclusions**
   - Exclude approved AI destinations and documented approved workflows only.
   - Exclude duplicate telemetry for the same upload transaction.

Tree outline:

```text
AND
├── AND: source is DLP / CASB
├── AND: transfer type is file upload
├── AND: outcome is successful / completed
├── AND: destination is AI application and unapproved
├── AND: classification is restricted / confidential / regulated
└── AGGREGATION:
    ├── Group by user + host + AI destination
    ├── Count distinct upload transaction / file identifiers
    └── Trigger when distinct count >= threshold in rolling window
```

## Aggregation
Suggested initial threshold for tuning:
- At least **3 distinct sensitive upload transactions** by the same user + host + AI destination within **30 minutes**.
- Use a higher threshold or baseline for teams with approved high-volume workflows.
- Suppress repeat alerts for the same user + host + destination for 30 minutes, while preserving every contributing upload event.

Also consider a second condition for total sensitive bytes, such as a client-approved volume threshold. Do not make total bytes the only trigger because a small file may contain highly sensitive information.

Count distinct transactions or file hashes, not raw event count. If the DLP / CASB platform emits multiple records per transaction, deduplicate before aggregation.

## Elastic implementation: ES|QL or KQL?

**Recommended: ES|QL.** This rule requires a rolling count grouped by user, host, and destination, with deduplication of repeated telemetry. ES|QL is the better fit because it supports aggregation in the query. KQL can filter qualifying DLP events, but a separate threshold rule is required for the count and grouping.

### ES|QL query template

This query counts unique upload identifiers where the normalized field `shadow_ai.upload_id` is populated. If your source uses transaction ID or file hash instead, substitute the appropriate stable identifier. Validate the distinct-count function against your deployed ES|QL version.

```esql
FROM logs-*
| WHERE @timestamp >= NOW() - 30 minutes
  AND event.dataset IN ("dlp", "casb")
  AND shadow_ai.transfer_type == "file_upload"
  AND event.outcome == "success"
  AND shadow_ai.destination_status IN ("unapproved", "unknown")
  AND data_classification IN ("confidential", "restricted", "highly_confidential", "regulated")
  AND shadow_ai.upload_id IS NOT NULL
| STATS
    distinct_uploads = COUNT_DISTINCT(shadow_ai.upload_id),
    total_upload_bytes = SUM(file.size),
    first_seen = MIN(@timestamp),
    last_seen = MAX(@timestamp),
    classifications = VALUES(data_classification),
    policy_ids = VALUES(rule.id)
  BY user.name, host.name, shadow_ai.destination_app
| WHERE distinct_uploads >= 3
| SORT distinct_uploads DESC
```

If `COUNT_DISTINCT` or `VALUES` is unavailable in the deployed ES|QL version, use the supported equivalent or deduplicate the events in an ingest / transform pipeline before aggregation. If `file.size` is not populated, remove the byte sum. The upload ID must uniquely identify a transaction, not an individual raw log record.

### KQL event filter alternative

```kql
event.dataset : ("dlp" or "casb") and
shadow_ai.transfer_type : "file_upload" and
event.outcome : "success" and
shadow_ai.destination_status : ("unapproved" or "unknown") and
data_classification : ("confidential" or "restricted" or "highly_confidential" or "regulated") and
shadow_ai.upload_id : *
```

Use this KQL filter as the event condition for a threshold rule configured for at least 3 events in 30 minutes, grouped by user, host, and AI destination. Confirm whether your Elastic threshold-rule type supports distinct-count semantics. If it only counts events, deduplicate transactions before the rule or use ES|QL.

## Actions to create the rule

1. Confirm DLP / CASB upload and classification telemetry is ingested and includes a stable upload or transaction identifier.
2. Validate how the source represents successful, blocked, and attempted uploads.
3. Normalize user, host, destination application, destination approval status, transfer type, classification, file size, upload ID, and policy ID.
4. Confirm duplicate records for a single upload can be identified and deduplicated.
5. Establish a baseline of uploads by business unit and AI destination. Review expected legitimate bulk workflows.
6. In Elastic Security, create an ES|QL detection rule using the validated query. Set the 30-minute look-back and an execution interval appropriate to ingestion latency.
7. Set Critical severity for the successful multi-upload pattern. Create a separate High-severity rule for blocked attempts if required.
8. Configure alert suppression by user, host, and destination for 30 minutes. Ensure contributing upload events remain available in the investigation timeline.
9. In ArcSight ESM, create an active rule with the tree conditions and aggregation by user, host, and destination. Use distinct transaction / file identifiers if supported.
10. Test using three or more synthetic, harmless files and a controlled test destination. Confirm that duplicate telemetry does not inflate the count.
11. Tune thresholds with the client, document exceptions and owners, then enable production alerting.

## Investigation steps

1. Confirm that the alert is based on DLP / CASB upload transactions and not repeated proxy or firewall session records.
2. Review the number of distinct files / upload transactions, time range, total bytes, and classification levels.
3. Identify the user, endpoint, host, source IP, device status, and whether the account is privileged.
4. Confirm the AI application, tenant, destination FQDN, and whether the destination was approved at the time.
5. Determine whether each upload completed, was blocked, or partially completed. Preserve transaction IDs and policy actions.
6. Review each file's hash, permitted metadata, DLP classification, and policy match. Avoid copying sensitive content into the case.
7. Check whether the files belong to the same project, customer, business process, or data repository.
8. Search for other uploads by the user across different AI services and other users uploading to the same destination.
9. Correlate with endpoint telemetry for bulk file access, archive creation, staging directories, browser activity, and unusual processes.
10. Review identity and cloud logs for suspicious sign-ins, token use, or account compromise indicators.
11. Establish whether the activity was authorized. Contact the user and data owner through approved channels.
12. If unauthorized, follow the client's incident response process to stop further transfers, preserve evidence, and assess notification obligations.
13. Record the distinct file count, data categories, upload outcomes, scope, containment actions, and any tuning required.

## Tuning and validation notes
- Use distinct upload IDs / transactions, not raw event count.
- Three uploads in 30 minutes is a starting point for tuning, not a universal indicator of malicious activity.
- A single upload of highly sensitive data can still be Critical and should be detected by SAI-005.
- Do not treat multiple blocked attempts as confirmed data exfiltration.
- Keep per-file evidence available so the analyst can determine what was transferred.
