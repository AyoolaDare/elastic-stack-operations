# Shadow AI: Field Mapping, Deployment and Validation

## 1. Palo Alto Networks log sources

Collect and forward:

| PAN-OS log type | Use |
|---|---|
| Traffic | Session endpoints, application, action and byte counts |
| URL Filtering | Requested URL/domain and URL category |
| Data Filtering | Data-pattern/file inspection events when configured |
| Threat | Security detections and context |
| GlobalProtect | Remote user/VPN context |
| Authentication | Authentication context where applicable |
| Config/System | Policy/configuration change monitoring |

Configure Log Forwarding profiles, App-ID, URL Filtering, User-ID and Data Filtering profiles as required. TLS decryption can improve inspection but must be approved under privacy, legal and operational policy.

## 2. Elastic PAN-OS field mapping

Confirm fields against the installed integration version and actual events.

| Requirement | Candidate Elastic field | Notes |
|---|---|---|
| Dataset | event.dataset | Commonly panw.panos |
| PAN-OS type | panw.panos.type | e.g. TRAFFIC or THREAT |
| PAN-OS subtype | panw.panos.sub_type | e.g. url |
| Source IP | panw.panos.source.ip / source.ip | Validate by subtype |
| Source user | panw.panos.source.user / source.user.name / user.name | Validate |
| Destination domain | url.domain / destination.domain | URL and Traffic records differ |
| Destination IP | panw.panos.destination.ip / destination.ip | Validate |
| Application | panw.panos.network.application / network.application | App-ID |
| Client-to-server bytes | source.bytes | Source/client to destination/server |
| Server-to-client bytes | destination.bytes | Destination/server to source/client |
| Total bytes | network.bytes | Bidirectional; not outbound |
| URL | url.original | Depends on subtype |
| URL category | panw.panos.url.category | Validate |
| Device | panw.panos.device_name / observer.name | Validate |
| Session ID | flow/session fields | Validate exact mapping |

**Important:** URL Filtering and Traffic are separate records. Do not assume URL domain is present in Traffic. Use DNS/SWG enrichment to map destination IP/session to a domain where appropriate.

## 3. ArcSight field mapping

| Requirement | Candidate field |
|---|---|
| Source IP | sourceAddress |
| Destination IP | destinationAddress |
| Source user | sourceUserName |
| Destination user | destinationUserName |
| Destination hostname | destinationHostName |
| URL | requestUrl |
| Action | deviceAction |
| Vendor/product | deviceVendor / deviceProduct |
| Event class/category | deviceEventClassId / deviceEventCategory |
| Application | applicationProtocol |
| Outbound bytes | bytesOut or vendor-specific field |
| File and DLP data | vendor-specific parsed fields |

Inspect raw and parsed events together. Record actual field names, data types, example values and missing-field rate.

## 4. Additional log sources

| Source | Value | Useful fields |
|---|---|---|
| DNS | AI domain discovery | query.name, source.ip, answers, response code |
| SWG/proxy | HTTP and upload evidence | user, URL, method, action, upload bytes, file metadata |
| CASB | SaaS discovery and cloud file actions | app, user, file action, destination, classification |
| DLP | Content inspection | policy, data type, classification, action, transaction ID |
| EDR | Process/file/endpoint context | host.id, user.name, process, command line, file and network activity |
| Entra ID/IdP | OAuth grants and permissions | user, app ID, publisher, scopes, consent type |
| NetFlow | Traffic volume | 5-tuple, bytes, packets, timestamps |
| NAC/device management | Managed-device context | device ID, user, compliance state |

## 5. Proposed normalized DLP/SWG/CASB schema

Normalize source-specific upload events where possible:

| Field | Example |
|---|---|
| event.category | dlp |
| event.action | file_upload |
| user.name | employee identity |
| host.id | stable endpoint ID |
| source.ip | endpoint IP |
| destination.domain | chatgpt.com |
| file.name | report.xlsx |
| file.extension | xlsx |
| file.size | bytes |
| labels.data_classification | Confidential |
| labels.sensitive_data_type | API_KEY |
| labels.dlp_policy | policy identifier |
| labels.application_approved | false |
| event.id | source transaction/event ID |

These are normalization targets, not guaranteed vendor defaults. Preserve original vendor fields and event.original subject to data handling policy.

## 6. Controlled validation plan

Use synthetic test data and authorized test endpoints. Never upload real customer data, production secrets or personal information to a public AI service for testing.

| Test | Controlled action | Expected rule |
|---|---|---|
| T-001 | Visit unapproved AI domain | SAI-001 |
| T-002 | Repeatedly access unapproved AI | SAI-002 |
| T-003 | Upload benign test file to controlled test endpoint with upload telemetry | SAI-003 |
| T-004 | Generate test outbound transfer above threshold to controlled destination | SAI-004 |
| T-005 | Send DLP test pattern classified confidential to controlled endpoint | SAI-005 |
| T-006 | Trigger synthetic DLP secret test pattern | SAI-006 |
| T-007 | Generate four distinct synthetic DLP upload events in 15m | SAI-007 |
| T-008 | Privileged test account accesses test AI domain | SAI-008 |
| T-009 | Generate approved EDR test detection after test AI access on same endpoint | SAI-009 |
| T-010 | Grant consent to controlled test OAuth app | SAI-010 |

Record test time, source event ID, expected rule, actual alert ID, result, false-positive notes and approval.

## 7. Tuning and false-positive controls

- Maintain approved AI domains, applications and tenant IDs.
- Exclude sanctioned service accounts and test endpoints only through documented exceptions.
- Do not broadly exclude departments.
- Baseline outbound traffic before enforcing byte thresholds.
- Deduplicate DLP events using transaction IDs.
- Normalize usernames and endpoint identifiers.
- Prefer stable host IDs over source IP alone for endpoint correlation.
- Account for NAT, VPN, proxies and DHCP.
- Review newly discovered AI domains before classifying them.
- Avoid storing raw sensitive payloads or matched secrets in alerts.

## 8. Response guidance

1. Identify user, endpoint, destination AI application and time.
2. Confirm DLP classification and upload transaction.
3. Verify approval and business authorization.
4. Preserve event IDs, policy matches, file metadata and endpoint evidence.
5. Escalate under the incident response plan.
6. Assess removal options with the service provider where possible.
7. Rotate/revoke credentials if secrets were exposed.
8. Consider endpoint isolation or blocking only under the approved playbook.
9. Coordinate legal, privacy and regulatory obligations with appropriate teams.

## 9. Production readiness checklist

- [ ] PAN-OS Traffic and URL Filtering logs ingested.
- [ ] Data Filtering configured if relied upon.
- [ ] Approved/unapproved AI inventories approved.
- [ ] ArcSight parsed fields documented.
- [ ] Elastic index patterns and field mappings validated.
- [ ] User and endpoint enrichment available.
- [ ] DLP/CASB upload evidence ingested for content rules.
- [ ] Thresholds baselined.
- [ ] Exceptions documented.
- [ ] Test cases have evidence and outcomes.
- [ ] SOC ownership and severity approved.
- [ ] Rule execution and ingestion delays monitored.

## 10. Vendor references

- [Elastic Palo Alto Networks integration](https://www.elastic.co/docs/reference/integrations/panw)
- [Elastic ES|QL rules](https://www.elastic.co/docs/solutions/security/detect-and-alert/esql)
- [Elastic custom query rules](https://www.elastic.co/docs/solutions/security/detect-and-alert/custom-query)
- [Elastic threshold rules](https://www.elastic.co/docs/solutions/security/detect-and-alert/threshold)
- [Elastic EQL event correlation](https://www.elastic.co/docs/solutions/security/detect-and-alert/eql)
- [Palo Alto Networks PAN-OS documentation](https://docs.paloaltonetworks.com/)
