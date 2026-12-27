# AI Security Overview

AI security covers two related jobs: securing AI systems themselves, and using AI carefully in security operations. This page is the starting map for the AI Security track. Use it with the current [AI Security](README.md), [LLM Engineering](../llm-engineering/), [Incident Response and Automation](../incident-response-and-automation/), and [Ethics, Privacy, and Governance](../ethics-privacy-governance/) indexes.

Test and evaluate AI systems only when you own them or have explicit authorization.

## What changed by late 2026

Current guidance treats LLM applications, retrieval systems, tools, MCP servers, and autonomous agents as one connected attack surface, alongside classical model-robustness work.

- [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) is the current application-risk list. Prompt injection remains first. Excessive agency moved up, and system-prompt leakage was rescoped as hidden context exposure.
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) covers agent goal hijack, tool misuse, identity and privilege abuse, supply chain risk, unexpected code execution, memory and context poisoning, insecure inter-agent communication, cascading failures, human-agent trust exploitation, and rogue agents.
- [OWASP Agent Control Standard](https://genai.owasp.org/resource/agent-control-standard-acs/) (September 2026) defines runtime hooks so a guardian can allow, deny, modify, ask, or defer an agent action, with tracing and an agent bill of materials.
- [MITRE ATLAS](https://atlas.mitre.org/) is the living knowledge base of adversary tactics and techniques against AI systems. The December 2026 data release added a Defense Impairment tactic and more agent-focused techniques.
- The UK NCSC advises that [prompt injection is not SQL injection](https://www.ncsc.gov.uk/blog-post/prompt-injection-is-not-sql-injection). LLMs do not enforce a data and instruction boundary, so the practical goal is to reduce likelihood and impact with least privilege, deterministic controls, and monitoring.
- NIST released a December 2026 draft update to its AI risk framework. U.S. government pages now use Super Intelligence (SI) for this work. The 2023 AI RMF and the [Generative AI Profile (NIST AI 600-1)](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence) remain the widely used voluntary baselines until the draft is finalized.
- The [EU AI Act](https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai) is in phased application. After the 2026 Digital Omnibus, Annex III high-risk rules apply from 2 December 2027, and Annex I product rules from 2 August 2028. Transparency, GPAI, and prohibition rules are already in force.
- The [Stanford 2026 AI Index](https://hai.stanford.edu/ai-index/2026-ai-index-report) reports that responsible AI is not keeping pace with capability gains, and that documented AI incidents rose from 233 in 2024 to 362 in 2025.

## Core topics in this track

### Risk, governance, and threat models

Start here if you need a common language for AI risk before testing or buying tools.

- [AI risk management](ai-risk-management/) and [ai_risk_management](ai_risk_management/) - NIST, ISO, EU, and sector guidance.
- [CoSAI Risk Map](Coalition-for-Secure-AI-CoSAI-Risk-Map.md) - lifecycle risks and controls mapped to ATLAS, NIST, and OWASP.
- [OWASP AI Exchange](https://owaspai.org/) - the current home of the former OWASP AI Security and Privacy Guide, including the [AI security overview](https://owaspai.org/docs/ai_security_overview/).
- [Google SAIF](https://saif.google/secure-ai-framework) - lifecycle risk map, with a separate [agent focus](https://saif.google/secure-ai-framework/focus-on-agents).
- [OWASP Machine Learning Security Top 10](https://mltop10.info/) - predictive and classical ML risks that still apply beside LLM guidance.

### Model, application, and prompt security

These notes cover how models and GenAI applications fail, and how to test them.

- [Model and GenAI application security testing](model_and_genai_application_security_testing.md)
- [Model security testing](model_security_testing.md)
- [Prompt injection](prompt-injection/) - direct and indirect injection, impact, and defensive design. Pair this with least privilege for any tool the model can call.
- [AI security tools](ai_security_tools.md) - authorized red-teaming, evaluation, firewall, and redaction resources.

### Red teaming, agents, MCP, and skills

Agentic systems add tools, memory, identity, and autonomy. Evaluate the harness and connected services, not only the model.

- [AI algorithmic red teaming](ai-algorithmic-red-teaming/) - methodology, test surfaces, and evaluation metrics.
- [OWASP GenAI Red Teaming Manual Version 1.0](https://genai.owasp.org/resource/genai-red-teaming-manual-version-1-0/) - October 2026 methodology for models, applications, multimodal systems, and agents.
- [CSA Agentic AI Red Teaming Guide](https://cloudsecurityalliance.org/artifacts/agentic-ai-red-teaming-guide)
- [MCP Security](MCP-Security/) - host, client, and server risks for the [Model Context Protocol](https://modelcontextprotocol.io/).
- [OpenClaw, DefenseClaw, and MAESTRO](openclaw/) - agent framework case study, governance layer, and agentic threat modeling.
- [Agent skills](agent-skills/) - packaged agent playbooks. Treat skill files, scripts, and tool grants as part of the supply chain. The examples in this repo are scoped to defensive work.
- [CISA Careful Adoption of Agentic AI Services](https://www.cisa.gov/resources-tools/resources/careful-adoption-agentic-ai-services) - joint guidance revised December 2026, including harness and managed-service considerations.
- [NCSC: Thinking carefully before adopting agentic AI](https://www.ncsc.gov.uk/sites/default/files/2026-06/Thinking-carefully-before-adopting-agentic-AI.pdf)

### Training, supply chain, and operations

AI systems inherit ordinary software risk plus data, model, and vendor risk.

- [Training environment security](../incident-response-and-automation/training-environment-security/) - poisoning, inversion, supply chain, and infrastructure controls for training and fine-tuning.
- [CISA SI publications](https://www.cisa.gov/ai) - secure development, deployment, data security, OT integration, and agentic adoption guidance from CISA and partners.
- [NCSC Guidelines for Secure AI System Development](https://www.ncsc.gov.uk/collection/guidelines-secure-ai-system-development) - secure design, development, deployment, and operation.
- [Monitoring](../incident-response-and-automation/monitoring.md) - observability for AI systems after deployment.

## Suggested paths

- New to AI security: risk management notes, then the OWASP LLM and Agentic Top 10 lists, then prompt injection and the tools list.
- Building or reviewing an AI application: model and GenAI testing notes, prompt injection, MCP security, and training-environment security.
- Reviewing agents: Agentic Top 10, Agent Control Standard, MCP security, OpenClaw/MAESTRO notes, and the CISA/NCSC agentic guidance.
- Using AI in security operations: [AI for incident response](../incident-response-and-automation/ai-for-incident-response/) and the ethics, privacy, and governance track.

## Related external indexes

- [OWASP GenAI Security Project](https://genai.owasp.org/)
- [OWASP AI Exchange testing guidance](https://owaspai.org/docs/5_testing/)
- [Cisco AI Security](https://aisecurity.cisco.com/)
- [Awesome LLM Security](https://github.com/corca-ai/awesome-llm-security)
- [ISO/IEC 42001](https://www.iso.org/standard/81230.html) - AI management system standard
