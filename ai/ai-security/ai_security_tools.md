# AI Security Tools

This is a curated list of AI security tools for authorized testing, evaluation, and defensive controls. Use these tools only on systems you own or are explicitly authorized to assess.

## Open Source Tools for AI Red Teaming

### Predictive AI

These tools evaluate classical machine-learning models against evasion, poisoning, extraction, and related robustness tests. OWASP AI Exchange still lists them as the core open-source predictive-AI red-teaming set.

- [The Adversarial Robustness Toolbox (ART)](https://github.com/Trusted-AI/adversarial-robustness-toolbox) - Linux Foundation AI & Data toolbox for evaluating and defending machine-learning models against adversarial threats.
- [Armory](https://github.com/twosixlabs/armory) - Adversarial robustness evaluation test bed. OWASP also points to the related [armory-library](https://github.com/twosixlabs/armory-library).
- [Foolbox](https://github.com/bethgelab/foolbox) - Python toolbox for creating adversarial examples against neural networks in PyTorch, TensorFlow, and JAX.
- [DeepSec](https://github.com/ryderling/DEEPSEC) - Uniform platform for security analysis of deep-learning models.
- [TextAttack](https://github.com/QData/TextAttack) - NLP framework for adversarial examples, data augmentation, and model training.

### Generative AI

- [PyRIT](https://github.com/microsoft/PyRIT) - Microsoft's open-source AI red-teaming toolkit. The older [Azure/PyRIT](https://github.com/Azure/PyRIT) repository is archived. Docs: [microsoft.github.io/PyRIT](https://microsoft.github.io/PyRIT/).
- [Microsoft Foundry AI Red Teaming Agent](https://learn.microsoft.com/en-us/azure/foundry/concepts/ai-red-teaming-agent) - Managed PyRIT-based scanning, scoring, and reporting for Foundry model and agent deployments.
- [Garak](https://github.com/NVIDIA/garak) - NVIDIA's LLM vulnerability scanner. Project home: [garak.ai](https://garak.ai/). Release 0.18.0 (December 2026) expanded technique and intent probes.
- [Promptfoo](https://github.com/promptfoo/promptfoo) - CLI and library for evaluating and red-teaming LLM apps, agents, and RAG systems. Promptfoo is now part of OpenAI and remains open source.
- [Prompt Fuzzer](https://github.com/prompt-security/ps-fuzz) - Open-source system-prompt tester from Prompt Security, now a SentinelOne company. Latest package release is 2.1.1 (August 2026).
- [Guardrails](https://github.com/guardrails-ai/guardrails) - Input and output guards for LLM applications. Hub: [guardrailsai.com/hub](https://guardrailsai.com/hub).
- [PlexyGlass](https://github.com/w4-advisory/plexiglass) - Toolkit for detecting and protecting against LLM vulnerabilities. The previous `safellama/plexiglass` URL redirects here.
- [PurpleLlama](https://github.com/meta-llama/PurpleLlama) - Meta's LLM security tools, including Prompt Guard 2, LlamaFirewall, CodeShield, and CyberSecEval. The older `facebookresearch/PurpleLlama` URL redirects here.
- [NVIDIA NeMo Guardrails](https://github.com/NVIDIA-NeMo/Guardrails) - Programmable safety and security controls for LLM and agent applications, including tool-call checks. Docs: [docs.nvidia.com/nemo/guardrails/latest](https://docs.nvidia.com/nemo/guardrails/latest).
- [jailbreak-evaluation](https://github.com/archive-controllability/jailbreak-evaluation) - Python package for language-model jailbreak evaluation. The original `controllability/jailbreak-evaluation` URL now redirects here.
- [Argus](https://github.com/gy15901580825/Argus) - Open-source red-team testing for AI agents, with probes mapped to the OWASP LLM Top 10, MITRE ATLAS, and NIST AI RMF. Supports CLI, GitHub Action, SARIF, and JUnit output.

## Prompt Firewall and Redaction

These products intercept prompts and responses and apply security or privacy rules. Some redact private data, some detect injection or jailbreak attempts, and many do both. Treat detections as one control layer. Pair them with least privilege, output validation, and human approval for high-risk actions.

- [Cisco AI Defense](https://www.cisco.com/site/us/en/products/security/ai-defense/index.html) - Inventory, supply-chain scanning, algorithmic red teaming, and runtime guardrails, including agent and MCP coverage.
- [Robust Intelligence](https://www.cisco.com/site/us/en/products/security/ai-defense/robust-intelligence-is-part-of-cisco/index.html) - Acquired by Cisco in October 2024 and now part of Cisco AI Defense.
- [Palo Alto Networks Prisma AIRS](https://www.paloaltonetworks.com/ai-security/prisma-airs) - AI security platform that absorbed Protect AI after the July 2025 acquisition. Covers runtime security, red teaming, supply-chain scanning, and agent controls.
- [Protect AI Rebuff](https://github.com/protectai/rebuff) - Open-source prompt-injection detector. The repository is archived, and the old playground host is no longer a reliable endpoint.
- [Protect AI LLM Guard](https://github.com/protectai/llm-guard) - Input and output scanners for prompt injection, PII, toxicity, and related checks. The repository was archived on 9 July 2026 and is no longer maintained. The old `protectai.com/llm-guard` product page returns 404.
- [HiddenLayer](https://www.hiddenlayer.com/platform) - AI security platform covering discovery, supply-chain scanning, attack simulation, and runtime protection. The older AIDR URL now lands on the platform pages; current runtime docs describe [AI Runtime Security](https://www.hiddenlayer.com/platform/ai-runtime-security).
- [Vigil LLM](https://github.com/deadbits/vigil-llm) - Detects prompt injections, jailbreaks, and other risky LLM inputs.
- [Check Point AI Agent Security](https://www.lakera.ai/ai-agent-security) - Formerly Lakera Guard. Runtime protection for LLM apps and agents, including prompt attacks, data leakage, and tool-use policy. Docs: [docs.lakera.ai/guard](https://docs.lakera.ai/guard). Check Point acquired Lakera in 2025.
- [Arthur Engine](https://github.com/Arthur-AI/arthur-engine) - Open-source engine for LLM guardrails, evaluation, and agent observability, including detection of PII leakage, hallucination, prompt injection, and toxicity. [Arthur Shield](https://www.arthur.ai/product/shield) remains the commercial LLM firewall product.
- [SentinelOne Prompt Security](https://www.sentinelone.com/platform/securing-ai-prompt/) - Runtime protection for employee AI use, homegrown AI apps, and agents. SentinelOne completed the Prompt Security acquisition in September 2025. The old `prompt.security` site now presents the SentinelOne AI security platform.
- [Limina](https://www.getlimina.ai/en) - Formerly Private AI. Detects, redacts, and replaces PII, PHI, and PCI in text and other data used with AI systems. Rebrand announced March 2026.
- [DynamoGuard](https://www.dynamo.ai/products/dynamoguard) - Runtime guardrails built from enterprise policies. The previous `/platform/dynamoguard` URL returns 404.
- [Skyflow for GenAI](https://www.skyflow.com/product/skyflow-for-genai) - Privacy vault controls that detect, redact, and re-identify sensitive data across LLM training, RAG, and inference. The old LLM Privacy Vault URL redirects here.
- [Guardrails AI](https://guardrailsai.com/hub) - Hosted hub and open-source framework for input and output validators.
- [isMalicious Prompt-Injection Scanner](https://ismalicious.com/prompt-injection-scanner) - Hosted API that scans untrusted text for prompt injection and checks the reputation of the links it contains before an AI agent acts on it. Also available as an MIT-licensed [MCP server](https://github.com/hexablob/ismalicious-mcp-server).

## AI Red Teaming Guidance

- [OWASP GenAI Red Teaming Guide](https://genai.owasp.org/resource/genai-red-teaming-guide/) - Version 1.0 covers model evaluation, implementation testing, infrastructure assessment, and runtime behavior analysis. The old `genaisecurityproject.com` URL redirects here.
- [OWASP GenAI Red Teaming Manual Version 1.0](https://genai.owasp.org/resource/genai-red-teaming-manual-version-1-0/) - October 2026 companion manual with an eight-phase methodology for models, applications, multimodal systems, and agents.
- [OWASP AI Red Teaming Initiative](https://genai.owasp.org/initiatives/ai-red-teaming-initiative/) - Current home for OWASP GenAI red-teaming and evaluation work.
- [OWASP AI Exchange: AI security testing](https://owaspai.org/docs/5_testing/) - Open-source tool reviews for predictive and generative AI red teaming.
- [OWASP AI Security Solutions Landscape for AI and Agentic Red Teaming Q2 2026](https://genai.owasp.org/resource/ai-security-solutions-landscape-for-ai-and-agentic-red-teaming-q2-2026/) - Maps red, blue, and purple teaming capabilities across the AI lifecycle.
- [CSA Agentic AI Red Teaming Guide](https://cloudsecurityalliance.org/artifacts/agentic-ai-red-teaming-guide) - Framework for testing agent permissioning, orchestration, memory, and supply-chain risks.
- [8kSec AI Security Roadmap](https://www.8ksec.io/roadmaps/ai-security/) - Learning path for AI and LLM security covering foundations, application and agent security, and model-level ML security. Use it for authorized study and lab work only.

## AI Red Teaming Datasets

Use these datasets only for authorized evaluation of systems you are allowed to test. They contain harmful or offensive material by design.

- [AttaQ Dataset](https://huggingface.co/datasets/ibm-research/AttaQ) - IBM red-teaming dataset of 1,402 adversarial questions across deception, discrimination, harmful information, substance abuse, sexual content, PII, and violence. The older `ibm/AttaQ` URL redirects here.
- [HarmBench: A Standardized Evaluation Framework for Automated Red Teaming and Robust Refusal](https://arxiv.org/pdf/2402.04249) - Standardized evaluation framework for automated red teaming and refusal robustness.
- [AgentShield Benchmark](https://github.com/doronp/agentshield-benchmark) - Open Apache-2.0 benchmark for agent security products. The corpus covers prompt injection, jailbreak, data exfiltration, tool abuse, multi-agent, provenance, and over-refusal controls. The maintainers also ship a commercial product scored on the same benchmark.

## GenAI Security Standards and Solution Landscapes

- [OWASP GenAI Security Project](https://genai.owasp.org/) - Umbrella project for the LLM Top 10, AI security landscape, governance checklist, threat intelligence, agentic app security, secure AI adoption, data security, and AI red teaming initiatives.
  - [LLM Top 10 (2026)](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) - Current top risks for LLM and GenAI applications.
  - [AI Security Solutions Landscape for LLM and GenAI Apps Q2 2026](https://genai.owasp.org/resource/al-security-solutions-landscape-for-llm-and-gen-al-apps-q2-2026/) - Vendor-agnostic overview of tools mapped to key GenAI risks.
  - [Threat Defense COMPASS 1.0](https://genai.owasp.org/resource/owasp-genai-security-project-threat-defense-compass-1-0/) - Consolidated view of threats, vulnerabilities, defenses, and mitigations for GenAI systems.
  - [Solutions Reference Guide (Q2-Q3 2025)](https://genai.owasp.org/resource/owasp-genai-security-project-solutions-reference-guide-q2_q325/) - Catalog of commercial and open-source controls aligned to OWASP GenAI projects.

## AI Risk Maps and Secure Design Patterns

- [Coalition for Secure AI (CoSAI)](https://github.com/cosai-oasis) - Community defining standards, patterns, and tools for secure AI.
- [CoSAI Risk Map / Secure AI Tooling](https://github.com/cosai-oasis/secure-ai-tooling) - Framework for mapping AI-specific security risks across the AI development lifecycle and identifying appropriate mitigations.
- [CoSAI Workstream 4 - Secure Design Patterns for Agentic Systems](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems) - Reusable design patterns for secure agentic and tool-using systems.
- [CoSAI Workstream 1 - Software Supply Chain Security for AI Systems](https://github.com/cosai-oasis/ws1-supply-chain) - Guidance and patterns for securing AI supply chains (models, datasets, components).
- [CoSAI Workstream 3 - AI Risk Governance](https://github.com/cosai-oasis/ws3-ai-risk-governance) - Governance patterns and controls that complement the technical tools listed above.

## Julia AI Security Tools

- [Oracle](https://github.com/bad-antics/oracle) - Julia vulnerability-discovery engine that combines static analysis, pattern matching, and machine-learning models. The repository describes NVD integration, CVE correlation, and CVSS scoring. Treat results as research output and validate findings independently.
