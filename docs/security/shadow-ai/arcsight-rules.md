# ArcSight ESM: Shadow AI Detection Rules

Field names are logical requirements. Validate actual parsed names and values from the deployed SmartConnectors before implementation.

## Reference lists
Create and maintain:
- `AI_UNAPPROVED_DOMAIN_LIST`
- `AI_APPROVED_DOMAIN_LIST`
- `AI_PRIVILEGED_USERS`
- `AI_SENSITIVE_CLASSIFICATIONS`
- `AI_SECRET_TYPES`
- `AI_TRUSTED_EXCEPTIONS`

Candidate domains for validation: `chatgpt.com`, `openai.com`, `claude.ai`, `anthropic.com`, `gemini.google.com`, `deepseek.com`, `perplexity.ai`, `poe.com`, `huggingface.co`, `grok.com`, `x.ai`. These are not exhaustive. Prefer exact FQDNs and application IDs; validate shared domains and API endpoints.

## Field mapping to validate

| Requirement | Candidate ArcSight field |
|---|---|
| Vendor/product | deviceVendor / deviceProduct |
| PAN-OS type/subtype | deviceEventCategory / deviceEventClassId / parsed subtype |
| Source IP | sourceAddress |
| Destination IP | destinationAddress |
| Destination hostname | destinationHostName / parsed requestUrl host |
| User | sourceUserName / destinationUserName |
| URL | requestUrl |
| Action | deviceAction |
| Application | applicationProtocol |
| Outbound bytes | bytesOut or vendor-specific field |
| File name/type | parsed vendor-specific fields |
| DLP classification/type | vendor-specific custom fields |
| Endpoint ID | parsed host/agent identifier |

## SAI-001: Access to unapproved public AI
**Sources:** PAN-OS URL Filtering, DNS, SWG. **Severity:** Medium.

```text
AND
+-- Device Vendor = Palo Alto Networks
+-- PAN-OS Log Type = URL Filtering
+-- Device Action = allow
+-- Destination Hostname IN AI_UNAPPROVED_DOMAIN_LIST
+-- Destination Hostname NOT IN AI_APPROVED_DOMAIN_LIST
```

Single-event alert. Include user, source IP, URL/domain, application, action, timestamp and firewall. This is access detection, not proof of upload.

## SAI-002: Repeated access to unapproved AI
**Sources:** PAN-OS URL Filtering. **Severity:** Medium.

```text
AND
+-- Device Vendor = Palo Alto Networks
+-- PAN-OS Log Type = URL Filtering
+-- Device Action = allow
+-- Destination Hostname IN AI_UNAPPROVED_DOMAIN_LIST
+-- AGGREGATION
    +-- Group By sourceAddress
    +-- Group By destinationUserName
    +-- Group By destinationHostName
    +-- Window = 30 minutes
    +-- Event Count >= 11
```

Tune for URL log generation frequency and repeat_count semantics.

## SAI-003: File upload to unapproved AI
**Sources:** SWG, CASB, DLP, PAN-OS Data Filtering. **Severity:** High.

```text
AND
+-- Destination Hostname IN AI_UNAPPROVED_DOMAIN_LIST
+-- Upload Indicator = TRUE
+-- OR File Transfer Direction = OUTBOUND
+-- File Upload / Transaction Event = TRUE
```

HTTP POST/PUT can be supporting evidence only, not proof of a file upload. Require an explicit upload/transaction field from the source.

## SAI-004: Large outbound transfer to unapproved AI
**Sources:** PAN-OS Traffic, NetFlow. **Severity:** High.

```text
AND
+-- Device Vendor = Palo Alto Networks
+-- PAN-OS Log Type = Traffic
+-- Device Action = allow
+-- Destination Hostname IN AI_UNAPPROVED_DOMAIN_LIST
+-- AGGREGATION
    +-- Group By sourceAddress
    +-- Group By user
    +-- Group By destinationHostName
    +-- Window = 10 minutes
    +-- SUM(bytesOut) > 10,485,760
```

Confirm bytesOut means client-to-server bytes. This is a triage threshold, not proof of exfiltration.

## SAI-005: Sensitive information uploaded to public AI
**Sources:** DLP/CASB plus network/proxy context. **Severity:** Critical.

```text
AND
+-- DLP Event Type = Upload / Data Transfer
+-- Destination Hostname IN AI_UNAPPROVED_DOMAIN_LIST
+-- DLP Classification IN
    +-- Confidential
    +-- OR Restricted
    +-- OR Highly Confidential
```

Prefer one DLP event containing destination and classification. Otherwise correlate on user + endpoint + destination within 5 minutes. Preserve policy ID, classification, data identifier and transaction ID.

## SAI-006: Credentials/API keys submitted to public AI
**Sources:** DLP/CASB. **Severity:** Critical.

```text
AND
+-- DLP Event Type = Upload / Submission
+-- Destination Hostname IN AI_UNAPPROVED_DOMAIN_LIST
+-- Sensitive Data Type IN AI_SECRET_TYPES
    +-- API_KEY
    +-- OR PASSWORD
    +-- OR ACCESS_TOKEN
    +-- OR PRIVATE_KEY
    +-- OR SECRET
```

Never place the secret value in the alert. Include only the detection type and safe evidence reference.

## SAI-007: Multiple sensitive uploads to public AI
**Sources:** DLP/CASB. **Severity:** Critical.

```text
AND
+-- DLP Event Type = Upload
+-- Destination Hostname IN AI_UNAPPROVED_DOMAIN_LIST
+-- DLP Classification IN AI_SENSITIVE_CLASSIFICATIONS
+-- AGGREGATION
    +-- Group By destinationUserName
    +-- Group By endpoint/sourceAddress
    +-- Group By destinationHostName
    +-- Window = 15 minutes
    +-- Distinct upload count >= 4
```

Deduplicate by DLP transaction ID before counting uploads.

## SAI-008: Unapproved AI access by privileged user
**Sources:** PAN-OS URL Filtering, AD/Entra ID. **Severity:** High.

```text
AND
+-- PAN-OS URL Filtering Event
+-- Device Action = allow
+-- Destination Hostname IN AI_UNAPPROVED_DOMAIN_LIST
+-- User IN AI_PRIVILEGED_USERS
```

Enrich identity from an authoritative directory. Avoid relying on stale usernames parsed from firewall events.

## SAI-009: AI access followed by suspicious endpoint activity
**Sources:** PAN-OS/SWG and EDR. **Severity:** High; raise only with additional evidence.

```text
SEQUENCE / CORRELATION
+-- EVENT 1: AI destination access allowed
    +-- Destination Hostname IN AI_UNAPPROVED_DOMAIN_LIST
+-- THEN within 15 minutes
+-- EVENT 2: EDR suspicious activity
    +-- Bulk file collection / unusual staging
    +-- OR suspicious archive creation
    +-- OR suspicious script execution
```

Join on stable endpoint ID and user where available. Do not alert solely on common archive utilities or PowerShell.

## SAI-010: OAuth consent to unapproved AI application
**Sources:** Entra ID/IdP audit, CASB. **Severity:** High.

```text
AND
+-- Identity Audit Event = OAuth Consent / App Consent
+-- Application ID NOT IN AI_APPROVED_APPLICATION_LIST
+-- Requested Permissions include sensitive scopes
    +-- Mail.Read / Mail.ReadWrite
    +-- Files.Read.All / Files.ReadWrite.All
    +-- Sites.Read.All / Sites.ReadWrite.All
```

Capture app ID, publisher, user, scopes and consent type. Validate permission semantics and tenant policy.

## ArcSight rollout
1. Validate PAN-OS URL Filtering, Traffic and Data Filtering parser fields.
2. Build SAI-001 and test against real events.
3. Add SAI-002 and SAI-004 after confirming aggregation semantics.
4. Integrate DLP/CASB before enabling SAI-003 and SAI-005–007.
5. Add identity enrichment for SAI-008 and EDR/IdP correlation for SAI-009–010.
6. Record rule owner, version, test evidence, exclusions and change approval.
