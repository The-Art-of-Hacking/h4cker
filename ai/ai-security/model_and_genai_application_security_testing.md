# Model and GenAI Application Security Testing

This is the entry point for authorized security testing of AI/ML models and GenAI applications. Test only systems you own or are explicitly allowed to assess.

Use it with:

- [ai_security_tools.md](ai_security_tools.md) - curated red-teaming, evaluation, firewall, and redaction tools.
- [ai_risk_management](ai_risk_management/README.md) and [ai-risk-management](ai-risk-management/README.md) - governance, regulatory, and risk frameworks.
- [prompt-injection](prompt-injection/README.md) - direct and indirect prompt injection, impact, and defensive design.
- [training environment security](../incident-response-and-automation/training-environment-security/README.md) - controls for training and fine-tuning environments.
- [AI algorithmic red teaming](ai-algorithmic-red-teaming/README.md) - test surfaces and evaluation metrics.
- [MCP Security](MCP-Security/README.md) - tool, resource, and server risks for agent connections.

## 1. Core guidance and taxonomies

- [OWASP GenAI Security Project](https://genai.owasp.org/)
  - [LLM Top 10 (2026)](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) - current risk list for LLM and GenAI applications. Prompt injection remains first. Excessive agency moved up, and system-prompt leakage was rescoped as hidden context exposure.
  - [Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) - goal hijack, tool misuse, identity and privilege abuse, supply chain, unexpected code execution, memory and context poisoning, inter-agent communication, cascading failures, human-agent trust, and rogue agents.
  - [GenAI Red Teaming Manual v1.0](https://genai.owasp.org/resource/genai-red-teaming-manual-version-1-0/) - October 2026 eight-phase method for models, applications, multimodal systems, and agents.
  - [AI Security Solutions Landscape for LLM and GenAI Apps Q2 2026](https://genai.owasp.org/resource/al-security-solutions-landscape-for-llm-and-gen-al-apps-q2-2026/) - maps controls to the lifecycle.
  - [Threat Defense COMPASS 1.0](https://genai.owasp.org/resource/owasp-genai-security-project-threat-defense-compass-1-0/) - checklist of threats, vulnerabilities, defenses, and mitigations.
- [OWASP AI Testing Guide](https://owasp.org/projects/ai-testing-guide) - v1 test cases for applications, models, infrastructure, and data. Source: [OWASP/www-project-ai-testing-guide](https://github.com/OWASP/www-project-ai-testing-guide).
- [OWASP AI Exchange](https://owaspai.org/) - current home of the former AI Security and Privacy Guide. Testing section: [AI security testing](https://owaspai.org/docs/5_testing/).
- [OWASP Machine Learning Security Top 10](https://mltop10.info/) - predictive and classical ML risks.
- [MITRE ATLAS](https://atlas.mitre.org/) - living matrix of tactics and techniques against AI systems, including agent and MCP activity in the December 2026 data.

## 2. Evaluation methods

Combine controlled tests with realistic exercises. A passing model test does not show how an application behaves with tools, retrieval, memory, and identity.

- [NIST TEVV-Athlon Framework (NIST AI 200-2, August 2026 draft)](https://www.nist.gov/artificial-intelligence/ai-research/tevv-athlon-framework-evaluating-ai-systems) - four-stage method for customized testing, evaluation, verification, and validation of models, LLMs, multimodal systems, and agents.
- [NIST ARIA Evaluation Planning Manual (NIST AI 200-3)](https://www.nist.gov/publications/aria-evaluation-planning-manual-elements-aria-style-ai-evaluations) - plans that combine model testing, red teaming, and user testing.
- [CSA Agentic AI Red Teaming Guide](https://cloudsecurityalliance.org/artifacts/agentic-ai-red-teaming-guide) - permissioning, orchestration, memory, and supply-chain testing for agents.
- [CISA SI publications](https://www.cisa.gov/ai) - includes red-teaming guidance that places AI evaluation inside existing software TEVV practice. U.S. government pages now use Super Intelligence (SI) for this work.
- [CAISI notes on agent red-teaming competitions](https://www.nist.gov/blogs/caissi-research-blog/insights-ai-agent-security-large-scale-red-teaming-competition) - public competitions found successful hijacking attempts against every tested frontier model, and success did not track model capability in a simple way.

## 3. Risk maps and design patterns

- [Coalition for Secure AI (CoSAI)](https://github.com/cosai-oasis)
  - [Risk Map / Secure AI Tooling](https://github.com/cosai-oasis/secure-ai-tooling) - lifecycle risks and controls.
  - [Workstream 4 - Secure Design Patterns for Agentic Systems](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems)
  - [Workstream 1 - Software Supply Chain Security for AI Systems](https://github.com/cosai-oasis/ws1-supply-chain)
- [CoSAI Risk Map summary](Coalition-for-Secure-AI-CoSAI-Risk-Map.md) - local walkthrough of the risk map.

## 4. Practical testing and tooling

See [ai_security_tools.md](ai_security_tools.md) for current owners and links. Useful groups:

- Predictive robustness: ART, Armory, Foolbox, DeepSec, and TextAttack.
- Generative and agent testing: PyRIT, Garak, Promptfoo, and Microsoft's Foundry AI Red Teaming Agent.
- Runtime controls: NeMo Guardrails, Guardrails AI, Cisco AI Defense, Prisma AIRS, Check Point AI Agent Security, and SentinelOne Prompt Security. Rebuff and LLM Guard are archived.

Use those tools for:

- Pre-deployment testing of evasion, leakage, injection, unsafe tool use, and supply-chain integrity.
- Runtime testing of guardrails, regression after model or prompt changes, and false-positive and false-negative rates.
- Observability after deployment. See [monitoring.md](../incident-response-and-automation/monitoring.md) for tracing and evaluation tools such as LangSmith, Langfuse, and OpenLLMetry.

Record scope, model and tool versions, data sources, success criteria, and what was not tested. Repeat tests after changes to the model, system prompt, retrieval corpus, permissions, or connected tools.
