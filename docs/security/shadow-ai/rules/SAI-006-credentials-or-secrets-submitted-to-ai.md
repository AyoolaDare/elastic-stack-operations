# SAI-006: Credentials or Secrets Submitted to AI

## Description
Detect when a DLP or CASB inspection event identifies credentials or secrets being submitted to an AI application. Examples include passwords, API keys, access tokens, private keys, connection strings, and other authentication material.

The detection must be driven by a DLP / CASB secret-detection result or an approved content-inspection control. Do not attempt to detect secrets by storing or searching raw prompt contents in SIEM. Alert metadata should contain the detection type, policy ID, redacted evidence reference, and transaction ID, not the secret value.

## Severity
**Critical**

A confirmed successful submission of a valid credential or active secret to an unapproved AI service is Critical. If the attempt was blocked before transmission, use High or the client's blocked-attempt severity. Escalate immediately when the exposed secret is privileged, production-scoped, or grants access to sensitive systems.

## Required telemetry and normalized fields
Preferred sources: DLP and CASB content inspection. Supporting sources: SWG, EDR, identity provider, secrets-management audit logs.

Normalize:
- `@timestamp`, `event.dataset`, `event.action`, `event.outcome`
- `user.name`, `user.id`, `host.name`, `host.id`
- `shadow_ai.destination_app`, `shadow_ai.destination_status`
- `shadow_ai.transfer_type` = `prompt_submission`, `file_upload`, or confirmed content submission
- `data_type` or `dlp.match_type` = `password`, `api_key`, `access_token`, `private_key`, etc.
- `rule.id`, `rule.name`, `dlp.policy_action`, `event.reason`
- `secret.fingerprint` or a non-reversible detector reference, if supported
- Transaction / session ID and redacted evidence reference

Never send the actual secret, full prompt, or unredacted file content to Elastic, ArcSight, alert notifications, or ticket descriptions.

## ArcSight ESM: tree-style conditions

Build the rule as an AND group:

1. **Inspection source**
   - Device Vendor / Product is approved DLP or CASB.
   - Event indicates a content inspection / secret detection match.
2. **Secret classification**
   - Match type is one of password, API key, access token, private key, certificate private material, connection string, or another approved secret category.
   - OR DLP policy ID belongs to the maintained high-confidence credential-exposure policy list.
3. **AI destination**
   - Destination application / FQDN matches the AI application inventory.
   - Destination is unapproved or prohibited by policy.
4. **Submission evidence**
   - Transaction type is prompt submission, file upload, or another confirmed content submission.
   - Distinguish attempted, blocked, and successful outcomes.
5. **Exclusions**
   - Exclude only approved test fixtures and documented authorized workflows. Never create a broad exception for administrators or developers.

Tree outline:

```text
AND
├── AND: source is DLP / CASB content inspection
├── AND: event is a confirmed secret / credential match
├── AND: destination is an AI application
├── AND: destination is unapproved / prohibited
├── AND: event is prompt / file / content submission
└── NOT: approved test fixture / documented exception
```

Use a high-confidence DLP detector or policy ID. Generic keyword matches such as the word "password" should not independently trigger a Critical alert.

## Aggregation
Alert on each distinct secret exposure, while suppressing duplicate records for the same transaction.

Recommended grouping:
- Transaction ID
- User + host + destination application
- Secret type / DLP policy ID
- Secret fingerprint, if a safe non-reversible fingerprint is available

Suggested suppression: 10 minutes for the same transaction and secret type. Do not group different secret types into one generic alert without retaining the individual match details.

Enrich the alert with the affected system or credential owner only through an approved secrets inventory. Do not retrieve the secret value to enrich the alert.

## Elastic implementation: ES|QL or KQL?

**Recommended: ES|QL** when you need to group duplicate DLP findings, summarize distinct secret types, and correlate by user, endpoint, and destination. A KQL custom-query rule is also suitable for a single DLP event match. In either case, detection must use the DLP / CASB classification, not raw prompt text.

### ES|QL query template

```esql
FROM logs-*
| WHERE @timestamp >= NOW() - 10 minutes
  AND event.dataset IN ("dlp", "casb")
  AND shadow_ai.destination_app IS NOT NULL
  AND shadow_ai.destination_status IN ("unapproved", "unknown")
  AND shadow_ai.transfer_type IN ("prompt_submission", "file_upload", "content_submission")
  AND dlp.match_type IN ("password", "api_key", "access_token", "private_key", "connection_string")
| STATS
    match_events = COUNT(*),
    first_seen = MIN(@timestamp),
    last_seen = MAX(@timestamp),
    secret_types = VALUES(dlp.match_type),
    policy_ids = VALUES(rule.id)
  BY user.name, host.name, shadow_ai.destination_app, transaction.id
| WHERE match_events >= 1
| SORT last_seen DESC
```

The field `transaction.id` may not exist in every integration. Replace it with the actual transaction identifier, or remove it from the grouping and use the available stable fields. Map `dlp.match_type` to your vendor's actual secret detector category. Ensure that this field contains only a category, never the matched secret.

### KQL event filter alternative

```kql
event.dataset : ("dlp" or "casb") and
shadow_ai.destination_status : ("unapproved" or "unknown") and
shadow_ai.transfer_type : ("prompt_submission" or "file_upload" or "content_submission") and
dlp.match_type : ("password" or "api_key" or "access_token" or "private_key" or "connection_string")
```

KQL is appropriate for event matching, with alert suppression configured on transaction ID and user / host / destination. It does not perform aggregation itself.

## Actions to create the rule

1. Confirm that DLP / CASB supports secret detection for the relevant AI applications and submission channels.
2. Review the secret detector policies. Use high-confidence patterns and vendor-supported validators to reduce false positives.
3. Ensure that DLP events expose only the secret category and policy metadata. Disable raw-content capture into SIEM alert fields.
4. Define the organization's approved AI destinations and prohibited destinations.
5. Normalize user, host, destination, submission type, outcome, secret category, policy ID, and transaction ID.
6. In Elastic Security, create an ES|QL detection rule with the validated query and a short schedule. Set Critical severity for successful credential submissions and create a separate High-severity rule for blocked attempts.
7. Configure alert suppression by transaction ID and secret type. Preserve individual findings for distinct secrets.
8. In ArcSight ESM, create an active rule using the tree conditions. Use a high-confidence detector policy list and map severity based on transfer outcome.
9. Test using synthetic, nonfunctional credential strings specifically created for DLP testing. Never test with live production credentials.
10. Validate notification content to ensure no secret value or sensitive prompt content is included.
11. Agree on an immediate escalation and credential-rotation workflow with the client's identity, application, and secrets-management owners.

## Investigation steps

1. Confirm the DLP / CASB event and verify the detector category and policy ID.
2. Establish whether the secret was in a prompt, uploaded file, code snippet, or another content submission.
3. Confirm destination application, tenant, approval status, transaction time, and transfer outcome.
4. Identify the user, endpoint, device status, source IP, and whether the activity was expected.
5. Determine the secret type and potential owner using a secrets inventory or service ownership record. Do not expose the secret value in the case.
6. Assess whether the secret is active, privileged, production-scoped, or grants access to sensitive data. Have the credential owner validate through approved systems.
7. If exposure is plausible, coordinate immediate revocation or rotation, token invalidation, and review of dependent services. Do not wait for proof of misuse before following the client's credential exposure procedure.
8. Review identity-provider, cloud, application, source-control, and secrets-manager logs for use of the credential after the exposure time.
9. Search for repeated submissions by the same user / host and for other credential types in the same transaction.
10. Determine whether the AI service retains submitted content, whether the account is enterprise-managed, and what retention / training controls apply. Obtain this information from the service owner and contract, not assumptions.
11. Preserve DLP evidence references, detector metadata, timestamps, transaction IDs, and credential-rotation records.
12. Escalate to the incident response and data-protection teams according to policy.

## Tuning and validation notes
- Never put raw secrets or complete prompt contents into SIEM.
- Generic keyword matching is not sufficient for Critical severity.
- Treat blocked and successful submissions differently.
- Coordinate credential rotation with the credential owner and service owner.
