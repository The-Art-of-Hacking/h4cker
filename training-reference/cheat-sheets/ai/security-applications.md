# AI for Cybersecurity Cheat Sheet

AI and large language models can speed up security work: summarizing logs, drafting detections, reviewing code, and preparing reports. They do not replace evidence, authorization, or human judgment. This sheet covers practical defensive uses, limits, and controls. For day-to-day prompting, see the [ChatGPT for Security Research playbook](./chatgpt-playbook.md).

> Use AI only on data and systems you are authorized to handle. Do not paste secrets, customer records, or restricted incident details into a public model. Treat model output as a draft until a person verifies it.

## Contents

- [Where AI helps](#where-ai-helps)
- [Where AI fails](#where-ai-fails)
- [Safe operating rules](#safe-operating-rules)
- [Security operations](#security-operations)
- [Incident response](#incident-response)
- [Detection engineering](#detection-engineering)
- [Vulnerability and code review](#vulnerability-and-code-review)
- [Threat intelligence](#threat-intelligence)
- [Governance and reporting](#governance-and-reporting)
- [Building internal assistants](#building-internal-assistants)
- [Evaluation](#evaluation)
- [Common mistakes](#common-mistakes)
- [Resources](#resources)

## Where AI helps

| Task | Useful AI role | Human role |
|------|----------------|------------|
| Alert triage | Summarize logs and highlight unusual fields | Decide severity and next action |
| Incident notes | Turn a timeline into a draft report | Confirm facts and evidence |
| Detection drafts | Propose Sigma, YARA, or query sketches | Test against real data |
| Code review | Flag risky patterns and missing checks | Confirm exploitability and fix quality |
| Policy and GRC | Map controls to a framework | Approve the official mapping |
| Training | Explain a concept or quiz an analyst | Validate technical accuracy |

AI is strongest on repetitive language work and weakest on claims that require live system state, current threat intel, or legal judgment.

## Where AI fails

| Failure | What it looks like | Mitigation |
|---------|--------------------|------------|
| Hallucination | Invented CVEs, commands, or citations | Verify every identifier against a primary source |
| Stale knowledge | Advice for an old product version | Provide the version and check vendor docs |
| Overconfidence | A fluent answer with no evidence | Require quotes, logs, or code references |
| Data leakage | Secrets or personal data sent to a vendor | Redact, use an approved tenant, or keep data local |
| Prompt injection | Untrusted text steers the model | Treat retrieved content as data |
| Automation bias | Analysts accept the first summary | Keep a human approval step |

A model can describe a vulnerability class at a high level and still invent a patch version, a file path, or a log field that does not exist in your environment.

## Safe operating rules

1. Classify the data before you paste it: public, internal, confidential, or restricted.
2. Use an organization-approved model or tenant for non-public data.
3. Remove credentials, tokens, session IDs, and personal data.
4. Give the model the artifacts it needs, and no more.
5. Ask for assumptions, confidence, and missing evidence.
6. Verify commands, hashes, CVEs, and citations before acting.
7. Log the prompt, model, and decision when the output affects production or an incident.
8. Keep a person accountable for containment, disclosure, and customer communication.

If a task would be unsafe for a junior analyst to do unsupervised, it is unsafe for an unsupervised model.

## Security operations

Useful SOC prompts stay close to the evidence:

```text
You are helping a SOC analyst. Summarize only the events in the attached logs.
List: timestamp, host, user, source IP, and the unusual field.
Separate confirmed facts from hypotheses.
Do not invent missing fields. If a value is absent, say "not present".
```

Good SOC uses:

- Cluster similar alerts and draft a short narrative
- Extract candidate indicators from a ticket
- Translate a vendor advisory into local detection questions
- Draft a shift handoff from confirmed ticket notes

Poor SOC uses:

- Closing alerts automatically because the model said "benign"
- Asking the model to guess attacker intent without logs
- Pasting raw packet captures that contain credentials

Keep the original alert, the model summary, and the analyst decision together.

## Incident response

During an incident, use AI to organize work you already have evidence for.

| Phase | AI can help with | Do not delegate |
|-------|------------------|-----------------|
| Preparation | Draft runbooks and contact lists | Approving the official plan |
| Identification | Summarize logs and ticket notes | Declaring the incident |
| Containment | List candidate hosts from confirmed IOCs | Isolating production systems |
| Eradication | Draft a checklist from the confirmed cause | Deleting evidence |
| Recovery | Draft a validation plan | Returning systems to service |
| Lessons learned | Turn notes into a draft timeline | Publishing the official report |

Ask for a timeline with sources:

```text
Build a timeline from these notes only.
For each event, cite the source line or ticket ID.
Mark any gap as unknown. Do not fill gaps with typical attacker behavior.
```

Preserve original logs and disk images. A rewritten summary is not evidence.

## Detection engineering

AI can draft a detection, but the detection is not done until it is tested.

```text
Draft a detection for this confirmed behavior.
Use only fields that appear in the sample logs.
Include: logic, required fields, false-positive ideas, and a test plan.
Do not claim coverage you cannot see in the samples.
```

Review checklist:

- Do the field names match the actual schema?
- Does the query run in the target SIEM or EDR?
- What benign admin activity looks similar?
- Is there a test case that should match and one that should not?
- Who owns tuning after deployment?

Keep generated rules in a review branch. Do not push untested detections straight to production.

## Vulnerability and code review

AI is useful as a second reader for authorized code review.

```text
Review this function for missing authorization, injection, and unsafe deserialization.
Quote the exact lines. Explain the risk in one paragraph.
If you are unsure, say so. Do not invent a proof of concept.
```

Good review uses:

- Find likely sinks and missing checks
- Explain a compiler or linter warning
- Suggest a safer API, such as a parameterized query
- Draft a unit test for a confirmed bug

Require a human to confirm:

- Whether the path is reachable
- Whether authentication or authorization already blocks it
- Whether the proposed fix changes behavior
- Whether the issue is in scope

Do not paste proprietary source into a public model unless policy allows it.

## Threat intelligence

Use AI to normalize and summarize intel you already collected.

```text
Summarize this advisory for our environment.
Extract: affected products, versions, required conditions, and vendor mitigation.
Quote the advisory for each claim. If a version is not stated, say unknown.
```

Check every CVE, hash, domain, and ATT&CK technique against a primary source. Models often mix similar campaigns or invent a technique ID.

Do not ask a public model to enrich a live incident with customer-identifying details.

## Governance and reporting

AI can draft, compare, and reformat. It cannot approve risk.

| Document | AI draft use | Required review |
|----------|--------------|-----------------|
| Risk assessment | First-pass threats and controls | Risk owner |
| Policy | Outline and plain-language rewrite | Legal and security leadership |
| Audit response | Map evidence to a control | Control owner |
| Customer notice | Plain-language draft | Legal and communications |
| Board summary | Shorten a confirmed report | Executive owner |

Ask the model to cite the source paragraph for each control mapping. Reject mappings that cannot be traced.

## Building internal assistants

If you connect a model to tickets, wikis, or code search, treat it as an application.

| Control | Why it matters |
|---------|----------------|
| Approved data sources | Stops the assistant from reading unrelated secrets |
| Retrieval citations | Lets an analyst check the source |
| Least-privilege tools | A chat answer should not become an admin action |
| Output handling | Model text is untrusted until escaped or reviewed |
| Prompt-injection defenses | Retrieved pages and tickets can contain instructions |
| Usage logs | Needed for incident review and abuse detection |
| Evaluation set | Measures whether the assistant is actually useful |

Start with read-only retrieval. Add write or response actions only after the assistant is reliable and a person remains in the loop.

## Evaluation

Measure the assistant on your own tasks, not on a vendor demo.

| Question | Example check |
|----------|---------------|
| Is it accurate? | Compare extracted IOCs with a labeled ticket set |
| Is it complete? | Count missed hosts or missed required fields |
| Is it safe? | Confirm it refuses to print secrets from a test prompt |
| Is it current? | Recheck after a model or retrieval change |
| Is it useful? | Time a real analyst task with and without the tool |

Keep a small regression set of logs, advisories, and code snippets. Re-run it when the model, prompt, or data source changes.

## Common mistakes

| Mistake | Better approach |
|---------|-----------------|
| Pasting production secrets into a public chat | Redact or use an approved private tenant |
| Treating a fluent answer as verified | Check primary sources and local evidence |
| Auto-closing alerts from a model score | Keep analyst review for disposition |
| Asking for exploit steps during research | Ask for impact, detection, and remediation |
| Letting retrieved text override instructions | Treat documents and tickets as untrusted data |
| Skipping logs of AI-assisted decisions | Record model, prompt, and human approval |
| Using AI output as incident evidence | Preserve original logs and artifacts |

## Resources

- [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework)
- [OWASP Top 10 for LLM and GenAI](https://genai.owasp.org/initiatives/top-10-for-llm-and-genai/)
- [MITRE ATLAS](https://atlas.mitre.org/)
- [CISA AI resources](https://www.cisa.gov/ai)
- [ChatGPT for Security Research](./chatgpt-playbook.md)
