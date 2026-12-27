# Agentic AI Security Resources: OpenClaw, DefenseClaw, and MAESTRO

This document summarizes three useful resources for an AI security curriculum: OpenClaw as an example of an agent framework with a large operational attack surface, DefenseClaw as a governance and guardrail layer for agentic AI, and MAESTRO as a threat modeling framework designed for agentic systems.

> Deploy and test these tools only on systems you own or are authorized to assess. Personal agents that can read files, run commands, and message other people need isolation, least privilege, and a current security review before any production use.

## Overview

| Topic | What it is | Why it matters |
|---|---|---|
| [OpenClaw](https://openclaw.ai/) | An open-source personal AI agent that runs on a computer and can use files, a browser, a terminal, and chat channels. | It is a strong case study for agentic AI risk because the agent can process untrusted content while holding real system privileges. Early 2026 reporting described exposed gateways, weak isolation, and malicious skills. The project now publishes a trust model, security audit, and ClawHub scanning, but residual risk remains. |
| [DefenseClaw](https://cisco-ai-defense.github.io/defenseclaw/) | A Cisco AI Defense open-source guardrail for AI coding agents and related agent runtimes. | It shows how discovery, skill and MCP scanning, runtime policy, and audit logs can wrap an agent without rewriting it. OpenClaw can send model calls through the DefenseClaw guardrail proxy. |
| [MAESTRO](https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro) | A Cloud Security Alliance threat modeling framework for agentic AI. | It helps security teams reason about layered, cross-system, and emergent threats that traditional software threat models do not fully capture. CSA described MAESTRO in December 2026 as a widely adopted seven-layer method, with v2 expected in January 2027. |

## OpenClaw

OpenClaw is an open-source AI agent that works on a user's computer. A person can send a task from a phone or chat app, and the agent can use local apps, files, and a browser to complete it. That autonomy is useful for demonstrations, and it also expands the attack surface: the agent can ingest untrusted messages, pages, and skills while holding credentials and tool access.

The current OpenClaw security model is explicit about its trust boundary. One Gateway is meant for one trusted operator, or for a team whose members trust each other. OpenClaw does not isolate mutually untrusted users who share a Gateway. Defaults are conservative on regular host installs: the Gateway listens on loopback, unknown direct-message senders usually receive a pairing code, and groups must be allowlisted. Containers are an exception to the loopback default and require authentication and the [exposure runbook](https://docs.openclaw.ai/gateway/security/exposure-runbook). Operators can check drift with `openclaw security audit`.

Early 2026 public reporting still matters as a case study. Researchers described internet-exposed administrative interfaces, localhost trust that failed behind a misconfigured reverse proxy, plaintext secrets, prompt-injection-driven data theft, and malicious ClawHub skills. Bitsight observed more than 30,000 exposed instances between January 27 and February 8, 2026. Those findings describe the risk of deploying a privileged agent without isolation and hardening.

The project has since published a formal security program. As of the December 14, 2026 review on the OpenClaw security page, maintainers reported no known compromise of OpenClaw infrastructure or official install channels, hundreds of published fixes, and ClawHub controls that include static analysis, VirusTotal, and NVIDIA SkillSpector. Third-party skills remain outside the core bulletin scope, and installed skills still run with the agent's privileges. The draft MITRE ATLAS threat model lists prompt injection, malicious skill persistence, credential theft, and unauthorized command execution as critical paths.

### Current OpenClaw security notes

- Treat one Gateway as one trust boundary. Give untrusted users separate Gateways and credentials.
- Keep the Gateway on loopback unless the exposure runbook is followed.
- Run `openclaw security audit` after install and after configuration changes.
- Review skills before install. Scanner results are signals.
- Assume prompt injection is possible whenever the agent reads untrusted content.
- Store and rotate credentials as if the agent host could be compromised.

### OpenClaw links

- Project site: [OpenClaw](https://openclaw.ai/)
- Documentation: [OpenClaw docs](https://docs.openclaw.ai/)
- Security overview: [OpenClaw Security](https://openclaw.ai/security)
- Gateway security guide: [OpenClaw Gateway security](https://docs.openclaw.ai/gateway/security)
- Threat model: [OpenClaw MITRE ATLAS threat model](https://docs.openclaw.ai/security/THREAT-MODEL-ATLAS)
- ClawHub security: [ClawHub security](https://docs.openclaw.ai/clawhub/security)
- Source code: [OpenClaw GitHub](https://github.com/openclaw/openclaw)
- Advisories: [OpenClaw GitHub advisories](https://github.com/openclaw/openclaw/security/advisories)
- Early security analysis: [Cisco blog on personal AI agents like OpenClaw](https://blogs.cisco.com/ai/personal-ai-agents-like-openclaw-are-a-security-nightmare)
- Early risk write-up: [Kaspersky blog on OpenClaw vulnerabilities](https://www.kaspersky.com/blog/openclaw-vulnerabilities-exposed/55263/)
- Early exposure analysis: [Bitsight on exposed OpenClaw instances](https://www.bitsight.com/blog/openclaw-ai-security-risks-exposed-instances)

## DefenseClaw

DefenseClaw is an open-source security governance layer from Cisco AI Defense. It started as a control plane around agentic runtimes such as OpenClaw and is now documented as a guardrail for AI coding agents, including Claude Code, Codex, GitHub Copilot CLI, Cursor, and other supported connectors. OpenClaw and ZeptoClaw send model calls through the DefenseClaw guardrail proxy.

DefenseClaw wraps the runtime instead of requiring teams to rewrite their agents. It can discover local agents, skills, and MCP servers; scan those components before use; inspect prompts and tool calls; allow, alert, or block according to policy; and keep a local audit trail. Observe mode records ordinary policy findings without enforcing them, but the strict pack's self-protection rule and failure handling can still block calls. Action mode can stop a call before it runs. An optional LLM judge can review what the rules leave open, and it cannot lower a rule finding.

The project also documents enterprise managed mode, optional OpenShell sandboxes, and export to OTLP, Splunk, or webhooks. Release 1.0.14, published December 22, 2026, added a preview Emergency Stop kill switch and additional inspection and detection updates. The public documentation site is the source of truth for install and operator workflows. Older repository Markdown files remain as pointers.

DefenseClaw reduces operational risk. It does not replace isolation, least privilege, or review of the agent itself.

### DefenseClaw links

- Project site: [DefenseClaw](https://cisco-ai-defense.github.io/defenseclaw/)
- Documentation: [DefenseClaw docs](https://cisco-ai-defense.github.io/defenseclaw/docs/)
- Download and install: [DefenseClaw download](https://cisco-ai-defense.github.io/defenseclaw/docs/get-started/download/)
- Quickstart: [DefenseClaw quickstart](https://cisco-ai-defense.github.io/defenseclaw/docs/get-started/quickstart/)
- Source code: [Cisco AI Defense DefenseClaw repository](https://github.com/cisco-ai-defense/defenseclaw)
- Releases: [DefenseClaw releases](https://github.com/cisco-ai-defense/defenseclaw/releases)
- Cisco AI Defense organization: [Cisco AI Defense GitHub](https://github.com/cisco-ai-defense)
- Related Cisco project: [Project CodeGuard](https://project-codeguard.org/)

## MAESTRO

MAESTRO stands for Multi-Agent Environment, Security, Threat, Risk, and Outcome. CSA published it on February 6, 2025 to support threat modeling for agentic AI systems. Traditional software threat models often miss emergent behavior, multi-agent interactions, dynamic tool use, and attacks that cross layers.

The current published method uses seven layers: foundation models, data operations, agent frameworks, deployment and infrastructure, evaluation and observability, security and compliance, and the agent ecosystem. Teams can keep STRIDE for conventional threats, OWASP lists for agentic failure types, and MITRE ATLAS for adversarial techniques, then use MAESTRO to organize the assessment across the agent stack.

CSA's December 9, 2026 update describes MAESTRO as a de facto industry method, citing SANS training, IriusRisk support, and guidance or conference material from AWS, Microsoft, and Cisco. CSA also said MAESTRO v2 is in progress and expected in mid-January 2027. Until that release, course materials should teach the published seven-layer model and note that a ten-layer revision is forthcoming.

MAESTRO is useful for teaching because it gives students a structured way to connect classic security ideas with AI-specific risks such as prompt injection, poisoned retrieval pipelines, goal misalignment, and malicious agent ecosystems. A later CSA series on agent architecture and the agentic control plane uses MAESTRO as the threat-modeling companion.

### MAESTRO links

- Original CSA overview: [Agentic AI Threat Modeling Framework: MAESTRO](https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro)
- December 2026 adoption update: [MAESTRO as an industry standard](https://cloudsecurityalliance.org/blog/2026/12/09/maestro-is-now-the-de-facto-industry-standard-for-agentic-ai-threat-modeling)
- Applied threat modeling: [Applying MAESTRO to real-world agentic AI threat models](https://cloudsecurityalliance.org/blog/2026/02/11/applying-maestro-to-real-world-agentic-ai-threat-models-from-framework-to-ci-cd-pipeline)
- Agent architecture companion: [AI Agents: Reference Architecture and Control Plane](https://cloudsecurityalliance.org/artifacts/ai-agents-architecture-and-control-plane)
- Control plane companion: [Securing the Agentic Control Plane](https://cloudsecurityalliance.org/artifacts/securing-the-agentic-control-plane)
- MAESTRO lab space: [Welcome to MAESTRO](https://labs.cloudsecurityalliance.org/maestro/)
- GitHub repository: [Cloud Security Alliance MAESTRO repository](https://github.com/CloudSecurityAlliance/MAESTRO)
- Additional explanation: [Snyk Labs on MAESTRO](https://labs.snyk.io/resources/maestro-threat-modeling/)
- Practitioner overview: [Practical DevSecOps on MAESTRO](https://www.practical-devsecops.com/maestro-agentic-ai-threat-modeling-framework/)
