# SAI-003: File Upload to Unapproved AI

## Description
Detect a successful file-transfer or upload event from an endpoint or user to an AI application that is not on the organization's approved AI application list. The strongest evidence comes from CASB, SWG or DLP transaction telemetry that explicitly identifies a file upload and its destination. Palo Alto Data Filtering can provide supporting evidence when the relevant traffic is inspectable and the profile is configured.

A web visit, DNS lookup, HTTP POST, or large byte count alone does **not** prove that a file was uploaded. Keep the alert title and analyst conclusion aligned with the evidence source.

## Severity
**High**

Raise to Critical when DLP classifies the uploaded content as highly sensitive, credentials, regulated data, or confirmed confidential intellectual property. Lower severity for a blocked upload with no data leaving the organization, while retaining the event for policy monitoring.

## Required telemetry and normalized fields
Preferred sources: CASB, DLP, SWG / secure web proxy, and PAN-OS Data Filtering.

Normalize these fields where available:
- `@timestamp`
- `event.dataset`, `event.category`, `event.action`, `event.outcome`
- `user.name`, `user.id`, `host.name`, `host.id`
- `url.domain` or `destination.domain`
- `file.name`, `file.extension`, `file.size`, `file.hash.sha256`
- `network.bytes`, `source.bytes`, `destination.bytes`
- `rule.name`, `rule.id`, `event.reason`
- A normalized destination classification such as `shadow_ai.destination_status` = `approved`, `unapproved`, or `unknown`
- A normalized upload indicator such as `shadow_ai.transfer_type` = `file_upload`

Field names vary by integration. Map the vendor's actual fields into a consistent schema before enabling the rule. Maintain approved and unapproved AI application inventories as lookup data, not as a permanent hard-coded list in every query.

## ArcSight ESM: tree-style conditions

Build the rule as an AND group with the following branches:

1. **Event source / category**
   - Device Vendor / Product is an approved CASB, DLP, SWG, or PAN-OS source.
   - OR event category / event type identifies file transfer, file upload, cloud application activity, or data filtering.
2. **Upload evidence**
   - Transfer action equals a vendor-confirmed upload action, such as `upload`, `file_upload`, or `file transfer`.
   - OR normalized `shadow_ai.transfer_type = file_upload`.
   - Require a successful or completed transfer for the primary alert. Create a separate lower-severity rule for blocked attempts.
3. **Destination**
   - Destination application / domain matches the maintained AI application inventory.
   - AND destination status equals `unapproved`.
   - Exclude approved AI applications and approved corporate integrations.
4. **Optional confidence enrichment**
   - File name, file object ID, file size, transaction ID, or DLP inspection result is present.
   - Do not require file name if the CASB/DLP product confirms an upload but does not expose the file name.
5. **Exclusions**
   - Exclude approved service accounts, sanctioned integrations, test accounts, and documented business exceptions.
   - Exclusions must be scoped by user, application, and expiry date.

Tree outline:

```text
AND
├── OR: event source is CASB / DLP / SWG / PAN-OS Data Filtering
├── AND: upload evidence is explicit
├── AND: transfer outcome is success / completed
├── AND: destination is an AI application
├── AND: destination status is unapproved
└── NOT: approved application / approved exception
```

Use the vendor's actual event values. Do not assume that every product uses the same spelling for upload or success.

## Aggregation and suppression
This is primarily an event-based rule. Group related events by:
- `user.name`
- `host.name`
- destination application or `url.domain`
- transaction ID / session ID when available

Recommended initial suppression: one alert per user + host + destination + file hash (or transaction ID) over 10 minutes. If no file hash or transaction ID exists, use user + host + destination over 5 minutes and retain the raw events for investigation.

Do not aggregate away distinct files. A user uploading five different files should remain distinguishable from one file generating five telemetry records.

## Elastic implementation: ES|QL or KQL?

**Recommended: ES|QL.** It is better for this use case when you need to group related upload events, deduplicate repeated telemetry, and aggregate by user, host, destination, or file. KQL is useful for a simple event filter, but it does not perform aggregation itself. If your Elastic version or rule type does not support the required ES|QL rule workflow, use a KQL custom-query rule for event filtering and a separate threshold rule for aggregation.

### ES|QL query template

The following assumes your ingestion pipeline normalizes upload events into the fields listed above. Replace the dataset names and action values with values verified in your environment.

```esql
FROM logs-*
| WHERE @timestamp >= NOW() - 10 minutes
  AND event.dataset IN ("casb", "dlp", "web_proxy", "panw.panos")
  AND shadow_ai.transfer_type == "file_upload"
  AND shadow_ai.destination_status == "unapproved"
  AND event.outcome == "success"
| STATS
    upload_events = COUNT(*),
    total_file_bytes = SUM(file.size),
    first_seen = MIN(@timestamp),
    last_seen = MAX(@timestamp),
    observed_files = VALUES(file.name),
    observed_domains = VALUES(url.domain)
  BY user.name, host.name, shadow_ai.destination_app
| WHERE upload_events >= 1
| SORT last_seen DESC
```

If the source reports the outcome as `allowed`, `completed`, or another vendor-specific value, normalize it during ingestion rather than adding many vendor values to the production query. If `file.size` is absent, remove the SUM expression. Validate whether `VALUES` is supported by the deployed ES|QL version and adjust the projection if needed.

### KQL event filter alternative

Use this only after confirming the field mappings and exact event values:

```kql
event.dataset : ("casb" or "dlp" or "web_proxy" or "panw.panos") and
shadow_ai.transfer_type : "file_upload" and
shadow_ai.destination_status : "unapproved" and
event.outcome : "success"
```

Configure a KQL custom-query rule for event matching. For grouping and thresholding, configure a separate threshold rule using user, host, and destination fields. KQL itself does not aggregate events.

## Actions to create the rule

1. Confirm CASB / DLP / SWG / PAN-OS upload events are being ingested and identify the actual dataset and action values.
2. Create or update the approved AI application inventory. Classify destinations as approved, unapproved, or unknown.
3. Normalize upload action, outcome, user, host, destination, file metadata, and transaction ID fields.
4. In Elastic Security, create a detection rule using ES|QL. Paste the validated query, set the look-back window and schedule, and map the alert to High severity.
5. Configure alert suppression using user, host, destination, and file hash / transaction ID where supported.
6. Add exceptions for approved applications and documented business use. Include an owner and expiry for each exception.
7. In ArcSight ESM, create an active rule with the tree conditions above. Add aggregation / suppression fields and route it to the SOC queue.
8. Test with a controlled upload of a harmless test file to an approved test AI tenant and a controlled unapproved test destination. Confirm that blocked and successful transfers are distinguished.
9. Tune false positives, document the data sources and rule version, then enable production alerting.

## Investigation steps

1. **Validate the event:** Confirm that the source explicitly records a file upload, not merely a web request or session.
2. **Identify the user and endpoint:** Review user ID, username, hostname, endpoint ID, source IP, and whether the device is managed.
3. **Validate the destination:** Resolve the AI application, exact FQDN, tenant, and whether the service is approved for the user's role.
4. **Establish transfer outcome:** Determine whether the upload completed, was blocked, or was only attempted. Check transaction and session IDs across products.
5. **Identify the file:** Review file name, type, size, hash, DLP classification, and sensitivity labels. Do not retrieve or expose file contents unless authorized and necessary.
6. **Establish scope:** Search for other uploads by the same user, host, destination, and file hash. Check whether other users or endpoints contacted the same destination.
7. **Correlate endpoint and identity activity:** Review recent downloads, archive creation, browser activity, unusual authentication, and endpoint alerts around the event time.
8. **Assess intent and authorization:** Contact the user or business owner through an approved process. Determine whether the activity was work-related, accidental, or unauthorized.
9. **Contain proportionately:** If policy and evidence justify it, block the destination or upload, revoke relevant sessions, isolate the endpoint, and preserve evidence. Coordinate with the client before disruptive actions.
10. **Document:** Record evidence, data classification, transfer outcome, scope, response, and any tuning or exception required.

## Tuning and validation notes
- A URL visit is not an upload.
- HTTP POST is not sufficient proof of file transfer.
- PAN-OS traffic logs alone generally do not expose HTTPS file contents.
- DLP / CASB transaction evidence should be preferred for confirming upload and content classification.
- Test with benign files and approved test accounts. Do not upload real confidential data to validate the rule.
