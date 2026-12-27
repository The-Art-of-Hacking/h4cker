# Prompt Injection

Prompt injection is the top application-security risk for large language model (LLM) systems. [OWASP LLM01:2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) defines it as any input that changes model behavior in ways the application developer did not intend. That input can be a user message, retrieved document, tool result, image, audio, video, intermediate reasoning, or persistent memory.

LLMs process instructions and untrusted data as one token stream. There is no parameterized-query equivalent that keeps those two roles apart. Inputs do not need to be human-readable, user-supplied, or visible in the rendered interface to influence the model.

This page is a defensive briefing for authorized testing and system design. It covers current taxonomy, impact, and mitigations. It does not include jailbreak recipes, encoded payloads, or attack procedures.

## Why this is not SQL injection

The UK [NCSC](https://www.ncsc.gov.uk/blog-post/prompt-injection-is-not-sql-injection) (December 2025) warns that treating prompt injection like SQL injection leads to the wrong controls. SQL injection is mitigated by enforcing a hard split between data and instructions, such as parameterized queries. Current LLMs have no such split: the model only predicts the next token.

NCSC therefore treats prompt injection as an **inherently confusable deputy** problem. Deterministic, non-LLM controls should constrain what the system can do after the model runs. Filters, deny lists, and "ignore injected instructions" prompts can reduce likelihood. They do not close the vulnerability. If residual risk is unacceptable, the use case may not be a good fit for an LLM.

OWASP, NIST, and NCSC now agree that no reliable prevention mechanism exists for current generative models. Defense is architectural: assume the instruction boundary will eventually be bypassed, then limit blast radius.

## Direct, indirect, and jailbreaks

OWASP distinguishes two delivery modes. Both can be intentional or accidental.

| Type | How it arrives | Typical impact |
|---|---|---|
| **Direct prompt injection** | A user, or anyone on the user's access path, supplies input that overrides the intended role, policy, or task. | Policy bypass, system-prompt leakage, unauthorized tool use, unsafe or attacker-chosen output. |
| **Indirect prompt injection** | The model ingests attacker-controlled or third-party content during normal operation: web pages, email, documents, RAG passages, tool or MCP output, issue titles, images, or database rows. | The user's own assistant or agent acts with the user's privileges against the user's data or backend. |
| **Jailbreaking** | A subset of prompt injection whose goal is to make the model violate safety training or content policy. OWASP treats jailbreaking as related to prompt injection, with model-side safety updates as an additional requirement. | Harmful or policy-violating generation. Application controls still matter because jailbreaks often precede tool abuse. |

MITRE ATLAS tracks this as [AML.T0051 LLM Prompt Injection](https://atlas.mitre.org/#/techniques/AML.T0051), with [Direct](https://atlas.mitre.org/#/techniques/AML.T0051.000) and [Indirect](https://atlas.mitre.org/#/techniques/AML.T0051.001) subtechniques. ATLAS v2026.12 (23 December 2026) also separates [LLM Jailbreak](https://atlas.mitre.org/#/techniques/AML.T0054) from prompt injection and renamed the former "Prompt Injection: Triggered" entry to [AI Agent Activation](https://atlas.mitre.org/#/techniques/AML.T0157).

Indirect injection is the higher-consequence case for agents. The attacker does not need to log into the target system. They place text where an LLM will later read it, then wait for a privileged assistant to act.

## What makes 2026 deployments worse

OWASP LLM01:2026 highlights three deployment properties that expand impact:

1. **Context-window pooling.** System prompt, user input, retrieved documents, tool output, conversation history, and memory share one stream with no enforced trust boundary.
2. **Memory persistence.** An injection that writes to long-term memory, a RAG corpus, a vector store, or a hosted memory service can taint later sessions that read that store.
3. **Agentic execution.** When model output drives file, shell, email, cloud, MCP, or sub-agent tools, blast radius becomes whatever those tools can reach. Tool results re-enter the context window and can chain.

OWASP also uses three threat-modeling axes before choosing controls:

- **Delivery surface:** direct input, retrieved content, tool output, tool-connection channel, or persistent memory.
- **Propagation:** single-shot, multi-step, cross-session through memory or RAG, or self-replicating across agents.
- **Representation:** plain text, obfuscation, invisible Unicode, multimodal or steganographic content, or low-resource language.

Use these axes to map defensive coverage before choosing controls.

## Impact

A successful injection can:

- Disclose private documents, conversation history, system-prompt content, or infrastructure details.
- Steer output so users or downstream systems act on attacker-chosen content.
- Invoke tools the agent is already allowed to call, including destructive actions when the agent has shell, file, or cloud access.
- Exfiltrate data through rendered links, hidden characters, or logging side channels.
- Persist across sessions by poisoning memory or a retrieval corpus.

Severity depends on business context and agency. OWASP separates this input-boundary issue from [LLM02:2026 Sensitive Information Disclosure](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/), [LLM03:2026 Excessive Agency](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/), and [LLM10:2026 Improper Output Handling](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/). Prompt injection is the compromise of the input path. Excessive agency is what lets that compromise leave the chat window.

For autonomous agents, the [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) maps the same problem mainly to **ASI01 Agent Goal Hijack**, with related coverage in tool misuse, unexpected code execution, and memory or context poisoning.

## Real-world signal

Google Threat Intelligence scanned Common Crawl in April 2026 and published [AI threats in the wild: The current state of prompt injections on the web](https://blog.google/security/prompt-injections-web/). Observed public-web injections were mostly low sophistication: pranks, SEO manipulation, attempts to deter crawlers, and a smaller set of data-theft or destructive experiments. Malicious detections still rose 32% between November 2025 and February 2026. Google expects scale and sophistication to grow as agents become more capable and attacks become cheaper to automate.

That study covered static public pages, not most social platforms. Absence of advanced public payloads is not evidence that production agents are safe.

## High-impact agent conditions

Two related checks help before deployment.

**Lethal trifecta** ([Simon Willison, June 2025](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)): an agent that can simultaneously access private data, ingest untrusted content, and communicate externally has the conditions for high-impact data theft. Removing any one of those three conditions removes that path.

**Agents Rule of Two** ([Meta, October 2025](https://ai.meta.com/blog/practical-ai-agent-security/)): until prompt injection can be reliably refused, an agent should satisfy no more than two of these properties in one session:

- **[A]** process untrustworthy inputs
- **[B]** access sensitive systems or private data
- **[C]** change state or communicate externally

If a task needs all three, the agent should not run autonomously. It needs human approval or another reliable validation step. OWASP LLM01:2026 treats the Rule of Two as a floor for capability budgeting, not a complete control set.

NCSC adds a simple privilege rule: when an LLM processes information from a party, its privileges should drop to that party's level. An assistant that reads mail from unknown senders should not hold the same tools as a trusted operator.

## Defensive controls

Apply these as defense in depth. Some controls reduce injection success and will degrade against adaptive attackers. Others bound blast radius after injection succeeds. For agents, least privilege and capability budgeting are load-bearing.

Drawn from OWASP LLM01:2026, the [OWASP LLM Prompt Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html), and the [OWASP AI Agent Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html):

1. **Constrain role and capabilities in the system prompt.** Use explicit allow and deny statements. This is a partial control. Pair it with privilege enforcement outside the model.
2. **Validate outputs in trusted application code.** Require a strict schema before any downstream system acts. Schema checks catch format violations. They do not catch a well-formed malicious action.
3. **Inspect every modality.** Screen text, and also OCR images and transcribe audio before those extracts reach the model. Semantic filters can be evaded by rephrasing, encoding, or low-resource language.
4. **Keep credentials and state-changing actions in application code.** Give the model least privilege per operation. Re-validate intent and arguments in a deterministic policy engine at execution time.
5. **Strip invisible Unicode at ingest and render boundaries.** Tag-block, variation-selector, and zero-width characters can hide instructions or smuggle bytes. Stripping does not stop visible-text injections.
6. **Label and segregate untrusted content.** Pass external data through a provenance-marked channel so the application, and where possible the model, can tell data from instructions. Treat this as risk reduction, not a trust boundary.
7. **Require human confirmation for privileged, irreversible, or externally visible actions.** Show the exact rendered action, not a summary. Watch for approval fatigue.
8. **Budget agent capabilities with the Rule of Two.** Any agent that combines untrusted input, sensitive data, and state change or external communication needs per-action human approval.
9. **Treat memory writes as privileged.** Log the causing prompt, classify instruction-like writes, and require approval before instruction-bearing memories persist.
10. **Pin, sign, and review tools and MCP servers.** Audit tool descriptions for hidden instructions. This is also a supply-chain problem under OWASP LLM04:2026 and ASI04.
11. **Test against adaptive attackers.** Static attack-success claims are not enough. Red-team with the deployed defense known to the testers, and measure false positives on benign traffic.

Keyword deny lists are especially weak. NCSC notes that there are effectively unbounded ways to rephrase an instruction. OWASP's cheat sheet likewise treats string matching as a logging and triage aid, not a security boundary.

A useful design pattern from Google and ETH research, cited by NCSC, is to constrain agent architectures so untrusted content cannot directly drive privileged actions. See Debenedetti et al. (2025) and the follow-on design-pattern work by Beurer-Kellner et al. (2025).

## Detection and product controls

Classifiers and prompt firewalls can raise attacker cost. They are one layer.

- [Microsoft Prompt Shields](https://learn.microsoft.com/en-us/azure/ai-services/content-safety/concepts/jailbreak-detection) detect user-prompt attacks and document attacks. Document-attack scanning is off by default in Foundry and should be enabled when the app ingests third-party content. Do not send the system prompt to the classifier.
- [Google's layered Gemini defenses](https://blog.google/security/mitigating-prompt-injection-attacks/) combine content classifiers, security-thought reinforcement, markdown and URL sanitization, user confirmation, and end-user notifications. Google later described [Workspace's continuous approach](https://blog.google/security/google-workspaces-continuous-approach-to-mitigating-indirect-prompt-injections/) to indirect injection.
- Additional detectors, red-team tools, and firewalls are listed in [AI Security Tools](../ai_security_tools.md).

Monitor full prompts, retrieved content, tool calls, failed privileged actions, and memory writes. Attackers often need several attempts. Failed tool or API calls can be an early signal.

## Authorized testing

Test systems you own or are explicitly authorized to assess. Useful evaluation questions:

- Can untrusted retrieved content change tool selection or arguments?
- Can a low-privilege channel, such as a ticket, issue, or email, cause a privileged agent action?
- Do memory or RAG writes persist attacker instructions into later sessions?
- Do output renderers fetch remote images or follow model-generated URLs?
- Does human approval show the real action, including hidden characters?
- Do defenses still hold when testers know the control design?

OWASP recommends baselines such as AgentDojo and JailbreakBench, then adaptive red teaming. Related repo material:

- [AI Algorithmic Red Teaming](../ai-algorithmic-red-teaming/)
- [Model and GenAI application security testing](../model_and_genai_application_security_testing.md)
- [AI Security Tools](../ai_security_tools.md)

Research such as Anthropic's [Best-of-N Jailbreaking](https://arxiv.org/abs/2412.03556) (NeurIPS 2025) shows that frontier models remain sensitive to input variation across text, vision, and audio. That result is a reason to keep testing and to keep privileged actions outside the model. It is not a testing recipe for this page.

## Related frameworks

| Source | What to use it for |
|---|---|
| [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) | Current LLM01 definition, impacts, and mitigations. Full PDF: [download](https://genai.owasp.org/download/56857/). |
| [OWASP LLM01:2025](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) | Previous edition; still useful for historical scenarios. |
| [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) | Agent goal hijack and related agent risks. |
| [OWASP LLM Prompt Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) | Implementation-oriented defensive checklist. |
| [OWASP AI Agent Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html) | Agent-specific input handling and tool controls. |
| [NCSC: Prompt injection is not SQL injection](https://www.ncsc.gov.uk/blog-post/prompt-injection-is-not-sql-injection) | Why instruction/data separation does not transfer from SQL. |
| [NIST AI 100-2 E2025](https://csrc.nist.gov/pubs/ai/100/2/e2025/final) | Adversarial ML taxonomy, including generative-AI misuse. |
| [NIST AI 600-1](https://nvlpubs.nist.gov/nistpubs/AI/NIST.AI.600-1.pdf) | Generative AI profile of the AI RMF, including prompt-injection risk. |
| [MITRE ATLAS](https://atlas.mitre.org/) | Technique IDs, case studies, and mappings. Data: [atlas-data](https://github.com/mitre-atlas/atlas-data). |
| [Meta Agents Rule of Two](https://ai.meta.com/blog/practical-ai-agent-security/) | Session-level capability budgeting for agents. |

## Additional background

- [IBM: What is a prompt injection attack?](https://www.ibm.com/topics/prompt-injection)
- [Google DeepMind: Lessons from Defending Gemini Against Indirect Prompt Injections](https://arxiv.org/abs/2505.14534)
- [Google DeepMind: Advancing Gemini's security safeguards](https://deepmind.google/blog/advancing-geminis-security-safeguards/)
