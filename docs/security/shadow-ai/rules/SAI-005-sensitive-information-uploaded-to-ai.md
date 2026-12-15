# SAI-005: Sensitive Information Uploaded to AI

## Description
Detect a confirmed upload to an AI application where DLP or CASB inspection classifies the uploaded content as sensitive, confidential, regulated, or otherwise restricted by organizational policy.

This is a high-confidence data-protection alert only when the inspection product provides content classification or a policy match tied to the upload transaction. A file name, extension, destination domain, or large byte count alone is not proof that the content is sensitive.

## Severity
**Critical**

Use Critical when a successful upload of data classified as restricted / highly confidential is confirmed. If the upload was blocked before data left the organization, use High or the client's policy-defined blocked-attempt severity. Severity should reflect transfer outcome, data classification, and business impact.

## Required telemetry and normalized fields
Preferred sources: DLP and CASB. SWG can provide supporting transaction and destination context.

Normalize:
- `@timestamp`, `event.dataset`, `event.action`, `event.outcome`
- `user.name`, `user.id`, `host.name`, `host.id`
- `url.domain`, `destination.domain`, `shadow_ai.destination_app`
- `shadow_ai.transfer_type` = `file_upload` or a validated prompt / content submission type
- `shadow_ai.destination_status`
- `file.name`, `file.size`, `file.hash.sha256`
- `data_classification`, `dlp.classification`, `rule.name`, `rule.id`
- `dlp.match_count`, `dlp.policy_action`, `event.reason`
- Transaction / session ID and inspection status

Do not ingest or place raw sensitive file contents, passwords, API keys, or personal data into alert fields. Use classification labels, match types, hashes, and redacted evidence references.

## ArcSight ESM: tree-style conditions

Build the rule as an AND group:

1. **Authoritative inspection source**
   - Device Vendor / Product is an approved DLP or CASB source.
   - Event represents a content inspection, policy match, or cloud upload transaction.
2. **Upload evidence**
   - Transfer type equals file upload or a confirmed content submission.
   - Transfer outcome equals successful / completed for the primary Critical alert.
3. **AI destination**
   - Destination application / FQDN matches AI application inventory.
   - Destination status is unapproved or explicitly prohibited by policy.
4. **Sensitive classification**
   - DLP classification is in the organization's restricted list, such as `confidential`, `restricted`, `highly_confidential`, or regulated-data categories.
   - OR DLP rule ID / policy ID matches an approved high-risk data-protection policy.
   - Require an actual inspection match, not merely a configured policy profile.
5. **Exclusions**
   - Exclude approved AI applications and approved, logged business workflows only where the policy permits.
   - Do not exclude a user simply because they are privileged or belong to IT.

Tree outline:

```text
AND
├── AND: source is DLP / CASB content inspection
├── AND: transaction is a confirmed upload / submission
├── AND: transfer outcome is successful / completed
├── AND: destination is an AI application
├── AND: destination is unapproved / prohibited
├── OR: classification is restricted / confidential / regulated
│       OR DLP policy ID is a high-risk policy
└── NOT: approved application / documented exception
```

Create a separate rule for blocked sensitive uploads so that attempted disclosure is visible without misreporting it as completed exfiltration.

## Aggregation
Alert on each confirmed sensitive upload, then suppress duplicate records that refer to the same transaction.

Recommended grouping:
- Transaction ID / session ID
- User + host + destination application
- File hash (when available)
- DLP policy ID and classification

Suggested suppression: 10 minutes for the same transaction ID. If no transaction ID is available, suppress duplicate user + host + destination + file hash events for 5 minutes.

Do not combine different files into one indistinguishable alert. Preserve the highest classification observed and the action / outcome for each upload.

## Elastic implementation: ES|QL or KQL?

**Recommended: ES|QL** for consistent filtering, grouping, deduplication, and adding contextual aggregates. The primary detection condition is a single authoritative DLP/CASB event, so a KQL custom-query rule can also be effective when no aggregation is needed. Use ES|QL where supported and validated in the deployed Elastic version.

### ES|QL query template

```esql
FROM logs-*
| WHERE @timestamp >= NOW() - 10 minutes
  AND event.dataset IN ("dlp", "casb")
  AND shadow_ai.transfer_type IN ("file_upload", "content_submission")
  AND event.outcome == "success"
  AND shadow_ai.destination_app IS NOT NULL
  AND shadow_ai.destination_status IN ("unapproved", "unknown")
  AND data_classification IN ("confidential", "restricted", "highly_confidential", "regulated")
| STATS
    matching_events = COUNT(*),
    first_seen = MIN(@timestamp),
    last_seen = MAX(@timestamp),
    dlp_policies = VALUES(rule.id),
    classifications = VALUES(data_classification),
    file_names = VALUES(file.name)
  BY user.name, host.name, shadow_ai.destination_app, file.hash.sha256
| WHERE matching_events >= 1
| SORT last_seen DESC
```

Map `data_classification` and `rule.id` to the actual fields in your DLP / CASB integration. If the source uses a different outcome value, normalize it. Remove file names from the alert projection if policy requires them to be masked; hashes and transaction IDs are often safer identifiers.

### KQL event filter alternative

```kql
event.dataset : ("dlp" or "casb") and
shadow_ai.transfer_type : ("file_upload" or "content_submission") and
event.outcome : "success" and
shadow_ai.destination_status : ("unapproved" or "unknown") and
data_classification : ("confidential" or "restricted" or "highly_confidential" or "regulated")
```

A KQL custom-query rule is suitable for matching each DLP/CASB event. Configure alert suppression by transaction ID or the available user / host / destination / file-hash fields. KQL does not aggregate events itself.

## Actions to create the rule

1. Confirm DLP / CASB can inspect the relevant upload transaction and classify content for the AI destinations in scope.
2. Confirm which events represent attempted, blocked, allowed, and completed transfers.
3. Map DLP classifications and policy IDs to the organization's data-classification policy. Agree which labels trigger Critical severity.
4. Normalize user, endpoint, destination application, upload type, outcome, classification, policy ID, transaction ID, and file hash.
5. Ensure sensitive content is redacted. Do not put raw file contents or secret values into Elastic alerts.
6. In Elastic Security, create an ES|QL detection rule using the validated query. Use a short execution interval and a look-back window that accounts for ingestion delay without generating duplicate alerts.
7. Set Critical severity for successful uploads of restricted content. Create a separate High-severity rule for blocked attempts.
8. Configure suppression using transaction ID or a stable composite key. Keep the original DLP / CASB event accessible.
9. In ArcSight ESM, build the tree rule using the conditions above and set the severity based on classification and transfer outcome.
10. Test with DLP-approved synthetic documents containing harmless test markers. Verify that the rule triggers only when the DLP engine returns the expected classification and destination.
11. Review false positives with the data-protection owner and SOC lead before production activation.

## Investigation steps

1. Confirm the alert originates from a DLP / CASB content inspection event.
2. Establish whether the upload was attempted, blocked, partially completed, or successful.
3. Identify the user, user ID, endpoint, hostname, source IP, and device management status.
4. Validate the AI application, tenant, exact destination, and approval status at the time of the event.
5. Review the DLP classification, policy ID, match type, confidence, and inspection result. Use redacted evidence only.
6. Identify the affected file using its hash, file name (if permitted), size, and transaction ID. Do not copy sensitive content into the incident ticket.
7. Determine the data categories involved, such as customer information, financial records, credentials, source code, or regulated personal data.
8. Search for other uploads by the same user / endpoint and other users uploading to the same AI destination.
9. Correlate with proxy, firewall, endpoint, identity, and cloud audit logs to establish scope and whether the transfer completed.
10. Contact the user and data owner through approved channels to establish business purpose and authorization.
11. Follow the incident response and privacy escalation process. Consider blocking further uploads, revoking sessions, isolating the endpoint, or initiating data-breach procedures as approved by the client.
12. Preserve original events, timestamps, transaction IDs, hashes, policy matches, and response actions.

## Tuning and validation notes
- DLP / CASB classification is the key evidence for sensitivity.
- A successful upload and a blocked attempt must not share the same outcome or severity.
- Never store raw secrets or sensitive document content in alert details.
- Ensure the DLP policy actually inspects the relevant AI upload channel and file type.
