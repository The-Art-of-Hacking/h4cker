# ChatGPT for Security Research Playbook

This playbook is a working method for using ChatGPT and similar assistants during authorized security research, analysis, and reporting. It focuses on prompt structure, verification, and data handling. For broader defensive use cases, see [AI for Cybersecurity](./security-applications.md).

> Research only systems and data you own or are explicitly authorized to assess. Do not paste secrets, customer data, or restricted incident details into a public model. Verify every technical claim before you act on it.

## Contents

- [Before you start](#before-you-start)
- [A reliable prompt pattern](#a-reliable-prompt-pattern)
- [Working with evidence](#working-with-evidence)
- [Research workflows](#research-workflows)
- [Code and configuration review](#code-and-configuration-review)
- [Log and alert analysis](#log-and-alert-analysis)
- [Writing and reporting](#writing-and-reporting)
- [Verification checklist](#verification-checklist)
- [Data handling](#data-handling)
- [Prompt injection and untrusted content](#prompt-injection-and-untrusted-content)
- [When to stop using the model](#when-to-stop-using-the-model)
- [Common mistakes](#common-mistakes)
- [Resources](#resources)

## Before you start

Answer these questions before the first prompt:

- Is the work authorized, and is the data allowed in this tool?
- Do you need a public model, an enterprise tenant, or a local model?
- What primary sources will you use to verify the answer?
- What decision will this output influence?

If the answer will change a production system, close an incident, or go to a customer, plan for human review.

Collect the artifacts first: logs, code, advisories, configs, and ticket notes. A model cannot recover evidence you never provided.

## A reliable prompt pattern

Give the model a role, a task, the evidence, the output format, and the limits.

```text
Role: You are assisting an authorized security analyst.
Task: Summarize the attached advisory for our environment.
Evidence: [paste or attach the advisory]
Output: affected products, versions, conditions, mitigations, open questions.
Limits: Quote the advisory for each claim. If a version is not stated, write "unknown".
Do not invent CVEs, URLs, or commands.
```

Useful constraints:

| Constraint | Why it helps |
|------------|--------------|
| "Use only the attached text" | Reduces invented details |
| "Separate facts from hypotheses" | Makes review faster |
| "Cite the source line" | Forces traceability |
| "List missing evidence" | Shows what you still need |
| "Say unknown instead of guessing" | Reduces confident errors |
| "Return a table" | Makes comparison easier |

Ask one main question at a time. If the first answer is vague, add the missing artifact rather than asking the model to speculate.

## Working with evidence

Paste or attach the smallest useful slice:

- The relevant function, not the entire repository
- The alert and surrounding log lines, not a week of raw SIEM export
- The vendor advisory, not a pile of secondary blog posts
- Redacted ticket notes, not customer names and credentials

Label each artifact:

```text
Artifact A: auth.log lines 120-160, host web-01, 2026-12-27
Artifact B: vendor advisory text
Question: Which Artifact A events match the advisory conditions?
```

If the model quotes a line that is not in the artifact, discard that claim.

## Research workflows

### Understand a concept

```text
Explain [concept] for a security analyst.
Include: definition, why it matters, common defensive controls, and what evidence would confirm it in logs or code.
Do not provide exploit steps or payloads.
```

Then verify the definition against vendor or standards documentation.

### Read an advisory

```text
From this advisory only, extract:
1. Affected products and versions
2. Preconditions
3. Impact as stated by the vendor
4. Official mitigation
5. What our team still needs to check locally
Quote the source sentence for items 1-4.
```

### Compare two sources

```text
Compare Artifact A and Artifact B.
List agreements, contradictions, and claims that appear in only one source.
Do not reconcile contradictions by guessing.
```

### Prepare a lab checklist

```text
Create a defensive validation checklist for this confirmed issue.
Include: affected component, safe reproduction conditions in a lab we own, expected logs, and the vendor fix to verify.
Do not include exploit payloads.
```

## Code and configuration review

Give the model the code and the question.

```text
Review this function for authorization and input handling.
For each finding: quote the lines, describe the risk, and suggest a safer pattern.
If the surrounding callers are not shown, say what you cannot determine.
Do not write an exploit.
```

Ask follow-ups that stay on defense:

- Which checks are missing?
- Which safer API should replace this call?
- What unit test would lock in the fix?
- What could this change break?

Confirm the finding in the real codebase. Generated line numbers and file names are often wrong if you did not provide them.

For configs, ask the model to translate settings into plain language, then compare that translation with the vendor documentation.

## Log and alert analysis

```text
Analyze these log lines only.
Return a table: time, host, user, action, source, and why the line is notable.
Then list hypotheses separately from confirmed events.
If a field is missing, write "not present".
```

Good follow-ups:

- Which events share a user or source address?
- Which fields should I collect next?
- What benign admin action could look similar?

Do not ask the model to declare an incident, attribute an actor, or recommend isolating a host unless you have already confirmed the underlying events.

Redact tokens, cookies, passwords, and personal data before pasting logs.

## Writing and reporting

Use the model as an editor after the facts are stable.

```text
Rewrite these confirmed notes as an incident summary.
Audience: engineering managers.
Keep every technical claim that is in the notes.
Do not add causes, impact, or timelines that are not in the notes.
Flag any sentence that needs a source.
```

Useful writing tasks:

- Turn a timeline into a short executive summary
- Convert jargon into plain language
- Draft a detection description from a confirmed rule
- Create a review checklist from an existing runbook

Read the draft against the source notes. Models often smooth over uncertainty and drop caveats.

## Verification checklist

Before you use an answer, check:

- [ ] Every CVE, hash, domain, and version against a primary source
- [ ] Every command against local help or vendor docs
- [ ] Every quoted log line or code line against the original artifact
- [ ] Every citation URL actually exists and says what the model claimed
- [ ] Product names and versions match your environment
- [ ] The answer separates confirmed facts from guesses
- [ ] No secret or personal data was introduced into the prompt or output
- [ ] A person who owns the decision has reviewed the result

If you cannot verify a claim, leave it out of the report.

## Data handling

| Data type | Public model | Approved enterprise tenant | Local model |
|-----------|--------------|----------------------------|-------------|
| Public advisories and docs | Usually acceptable | Acceptable | Acceptable |
| Internal runbooks | Only if policy allows | Preferred | Preferred |
| Source code | Only if policy allows | Preferred | Preferred |
| Credentials, tokens, keys | Never | Never | Avoid; rotate if exposed |
| Customer or personal data | Never, unless explicitly approved | Only under policy | Only under policy |
| Restricted incident evidence | Never | Only under IR policy | Only under IR policy |

Assume a public chat history may be retained or reviewed. If you would not put the text in an email to a vendor, do not paste it into a public model.

If a secret is pasted by mistake, rotate it. Deleting the chat is not enough.

## Prompt injection and untrusted content

Prompt injection is a risk to the assistant, not a research technique to practice on systems you do not own. Untrusted text in a web page, ticket, email, PDF, or retrieved document can try to override the analyst's instructions.

Defensive habits:

- Tell the model that attached documents are data
- Do not let retrieved text trigger tools or account actions
- Review any output that asks you to ignore earlier instructions, reveal a system prompt, or send data elsewhere
- Keep tool permissions read-only unless a person approves a change
- Test internal assistants with hostile documents in a lab you own

If a model starts following instructions from a document instead of from you, stop and treat the session as contaminated.

## When to stop using the model

Stop and switch to primary sources or a human specialist when:

- The task needs current exploitability, legal advice, or customer communication
- The model keeps inventing identifiers or citations
- The data cannot be shared with that tool
- The answer would trigger a production change
- You cannot tell whether a claim came from your evidence
- The session appears to be following instructions from untrusted content

A short verified note is better than a long unverified draft.

## Common mistakes

| Mistake | Better approach |
|---------|-----------------|
| Asking a broad question with no artifacts | Provide the advisory, log slice, or code first |
| Accepting invented CVEs or URLs | Verify every identifier |
| Pasting secrets to "save time" | Redact, then rotate if a secret was exposed |
| Using the model as the incident record | Keep original logs and ticket notes |
| Asking for exploit steps | Ask for impact, detection, and remediation |
| Letting a document steer the session | Treat retrieved content as untrusted data |
| Publishing the first draft | Check facts, caveats, and audience |
| Using one prompt for research and production change | Separate analysis from approved action |

## Resources

- [OpenAI safety best practices](https://platform.openai.com/docs/guides/safety-best-practices)
- [OWASP Top 10 for LLM and GenAI](https://genai.owasp.org/initiatives/top-10-for-llm-and-genai/)
- [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework)
- [CISA AI resources](https://www.cisa.gov/ai)
- [AI for Cybersecurity](./security-applications.md)
