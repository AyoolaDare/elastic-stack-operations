# Shadow AI Data Exfiltration Detection Pack

A SIEM detection engineering pack for identifying use of unapproved public AI services and detecting potential disclosure of organizational information to those services.

## Scope

This pack contains implementation guidance for:

- ArcSight ESM tree-style correlation rules.
- Elastic Security ES|QL rules.
- Elastic Security KQL custom-query and threshold rules.
- Palo Alto Networks PAN-OS as the primary network telemetry source.
- DNS, secure web gateway/proxy, DLP, CASB, EDR and identity enrichment as supporting sources.

**Detection distinction:** visiting an AI website is not proof of an upload, and an upload is not proof that the content was sensitive. Alerts must describe the evidence actually observed.

## Contents

| File | Purpose |
|---|---|
| [ArcSight rules](arcsight-rules.md) | Tree-style conditions, aggregation and correlation requirements for all rules |
| [Elastic ES|QL rules](elastic-esql.md) | ES|QL implementations and execution settings |
| [Elastic KQL rules](elastic-kql.md) | KQL custom-query and threshold filters |
| [Field mapping and deployment](field-mapping-and-deployment.md) | Palo Alto fields, normalization, prerequisites, testing and rollout |

## Detection catalogue

| ID | Detection | Main telemetry | Initial severity |
|---|---|---|---|
| SAI-001 | Access to unapproved public AI | PAN-OS URL Filtering, DNS, SWG | Medium |
| SAI-002 | Repeated access to unapproved AI | PAN-OS URL Filtering | Medium |
| SAI-003 | File upload to unapproved AI | SWG, CASB, DLP, PAN-OS Data Filtering | High |
| SAI-004 | Large outbound transfer to AI | PAN-OS Traffic, NetFlow | High |
| SAI-005 | Sensitive information uploaded to AI | DLP, CASB, SWG | Critical |
| SAI-006 | Credentials or secrets submitted to AI | DLP, CASB | Critical |
| SAI-007 | Multiple sensitive uploads to AI | DLP, CASB | Critical |
| SAI-008 | Privileged user accesses unapproved AI | PAN-OS, IdP/Directory | High |
| SAI-009 | AI access followed by suspicious endpoint activity | PAN-OS, EDR | High; escalate with evidence |
| SAI-010 | OAuth consent to unapproved AI application | Entra ID / IdP, CASB | High |

## Domain inventory

Start with a maintained inventory, not a permanently hard-coded list. Candidate domains for validation include:

- ChatGPT/OpenAI: `chatgpt.com`, `openai.com`
- Claude/Anthropic: `claude.ai`, `anthropic.com`
- Gemini: `gemini.google.com`
- DeepSeek: `deepseek.com`
- Perplexity: `perplexity.ai`
- Poe: `poe.com`
- Hugging Face: `huggingface.co`
- Grok/xAI: `grok.com`, `x.ai`

These are starting indicators only. Validate service domains, API endpoints, regional endpoints, shared hosting and business-approved services. A parent domain can host unrelated services. Prefer exact FQDNs and application identifiers where possible.

Maintain two separate lists:

1. **Approved AI applications**: permitted for defined business purposes.
2. **Unapproved AI applications**: not approved by organizational policy.

Do not equate "not on the list" with malicious. Unknown AI services should be classified as unapproved/unknown pending review.

## Important limitations

- PAN-OS traffic metadata alone cannot prove the contents of an HTTPS upload.
- TLS decryption may be required for deeper inspection, subject to legal, privacy and operational approval.
- Palo Alto Data Filtering capabilities depend on policy profiles, supported protocols, file types and inspection limits.
- DLP/CASB is the authoritative source for content classification and upload evidence when configured to inspect the transaction.
- HTTP POST is not sufficient evidence of file upload.
- File extension is not sufficient evidence that a file contains sensitive data.
- Large outbound byte counts are a triage signal, not proof of exfiltration.
- Correlation across products requires reliable user, endpoint, timestamp and destination normalization.

## Deployment order

1. Validate PAN-OS URL Filtering and Traffic ingestion.
2. Deploy SAI-001 and establish the AI application baseline.
3. Deploy SAI-002 and SAI-004 with tuned thresholds.
4. Integrate SWG/CASB/DLP upload events for SAI-003 and SAI-005 through SAI-007.
5. Enrich PAN-OS events with user and device identity for SAI-008.
6. Integrate EDR for SAI-009.
7. Integrate Entra ID/IdP audit events for SAI-010.
8. Test, tune, document exceptions and obtain SOC approval before enabling automated blocking.

## Validation status

The queries and rule logic in this repository are implementation templates. They have not been executed against the target organization's ArcSight or Elasticsearch data. Validate actual index names, parser mappings, event values, connector versions and rule scheduling before production deployment.

## References

- [Elastic Palo Alto Networks integration](https://www.elastic.co/docs/reference/integrations/panw)
- [Elastic ES|QL detection rules](https://www.elastic.co/docs/solutions/security/detect-and-alert/esql)
- [Elastic custom query rules](https://www.elastic.co/docs/solutions/security/detect-and-alert/custom-query)
- [Elastic threshold rules](https://www.elastic.co/docs/solutions/security/detect-and-alert/threshold)
- [Elastic EQL event correlation](https://www.elastic.co/docs/solutions/security/detect-and-alert/eql)
- [Palo Alto Networks PAN-OS documentation](https://docs.paloaltonetworks.com/)
