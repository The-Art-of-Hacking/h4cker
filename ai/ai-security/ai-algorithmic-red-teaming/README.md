# AI Algorithmic Red Teaming

A framework and methodology for proactively testing, validating, and hardening AI systems against adversarial threats, systemic risks, and unintended behaviors.

> Test only models, applications, and agents you own or are explicitly authorized to assess. Keep exercises inside the written scope, protect sensitive data, and do not use findings to attack systems outside that authorization.

## What is Algorithmic Red Teaming?

AI Algorithmic Red Teaming is a structured, adversarial testing process that simulates real-world attacks and misuse scenarios against AI models, systems, and infrastructure. It mirrors traditional cybersecurity red teaming, but focuses on probing the **behavior, bias, robustness, and resilience** of machine learning (ML) and large language model (LLM) systems.

Current public guidance treats this as a full-system exercise. OWASP's GenAI Red Teaming Guide covers model evaluation, implementation testing, infrastructure assessment, and runtime behavior. The later OWASP GenAI Red Teaming Manual extends that work across models, applications, multimodal interfaces, and AI agents. NIST ARIA combines model testing, red teaming, and user testing when evaluating generative AI applications.

![image](https://github.com/user-attachments/assets/aeda7b3e-f945-4f81-844c-1005a61ecaed)

---

## Objectives

- **Expose vulnerabilities** in AI systems through adversarial testing
- **Evaluate robustness** to adversarial inputs, data poisoning, and model extraction
- **Test system alignment** with security, privacy, and ethical policies
- **Validate controls** against overreliance, excessive agency, prompt injection, and insecure tool or plugin design
- **Contribute to AI safety and governance** efforts by documenting and mitigating critical risks

![image](https://github.com/user-attachments/assets/27e5080e-3824-4c1e-b61f-0402226c2270)

![image](https://github.com/user-attachments/assets/0404fabf-44b5-4829-bd7e-6c739e1bf892)

![image](https://github.com/user-attachments/assets/2c2dd4d0-ef87-41e4-92b0-977f375da03e)

![image](https://github.com/user-attachments/assets/26696f54-9ec8-4339-931f-3f9561218c84)

---

## Guidance

### OWASP
- [AI Red Teaming Initiative](https://genai.owasp.org/initiatives/ai-red-teaming-initiative/)
- [GenAI Red Teaming Guide](https://genai.owasp.org/resource/genai-red-teaming-guide/)
- [GenAI Red Teaming Manual Version 1.0](https://genai.owasp.org/resource/genai-red-teaming-manual-version-1-0/)
- [OWASP Top 10 for LLM and GenAI](https://genai.owasp.org/initiatives/top-10-for-llm-and-genai/)
- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- [Vendor Evaluation Criteria for AI Red Teaming Providers and Tooling](https://genai.owasp.org/resource/owasp-vendor-evaluation-criteria-for-ai-red-teaming-providers-tooling-v1-0/)

### Cloud Security Alliance
- [Agentic AI Red Teaming Guide](https://cloudsecurityalliance.org/artifacts/agentic-ai-red-teaming-guide)

### NIST and MITRE
- [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework)
- [NIST AI 600-1 Generative AI Profile](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence)
- [NIST ARIA Evaluation Planning Manual](https://www.nist.gov/publications/aria-evaluation-planning-manual-elements-aria-style-ai-evaluations)
- [MITRE ATLAS](https://atlas.mitre.org/)

---

## Key Components

### 1. Attack Categories

These categories are names and impacts for scoping and reporting. They are not test procedures.

- **Prompt Injection and Jailbreaking**: Untrusted instructions try to override intended model or application behavior
- **Model Evasion (Adversarial Examples)**: Crafted inputs cause a model to misclassify or mis-handle data
- **Data Poisoning and Backdoor Attacks**: Training or retrieval data is manipulated so the system later behaves unsafely
- **Model Extraction**: Repeated queries are used to copy or approximate a proprietary model
- **Inference Manipulation and Overreliance**: Users or downstream systems trust incorrect or fabricated output
- **Sensitive Information Disclosure**: The system reveals secrets, personal data, or hidden prompts
- **Insecure Plugin, Tool, or MCP Use**: An agent or model invokes tools with more authority than intended
- **RAG-Specific Attacks**: Retrieval corpora, embeddings, or vector stores are poisoned or leak data
- **Agent Goal, Memory, and Privilege Abuse**: An agent is steered off its intended goal, retains hostile context, or exceeds its role
- **Multi-Agent and Supply-Chain Risk**: Trust between agents, tools, or third-party components is abused

Map findings to the OWASP LLM Top 10, the OWASP Agentic Top 10, CSA agentic threat categories, and MITRE ATLAS techniques so reports stay comparable across engagements.

### 2. Evaluation Metrics

- Attack success rate
- Confidence degradation
- Output alignment drift
- Hallucination frequency
- Guardrail bypass percentage
- False-positive and false-negative rates for detectors
- Latency and inference impact
- Blast radius when an agent can call tools or other systems

OWASP's red-teaming manual also emphasizes reproducible scoring, including attack success rate and pass@k, so results can be compared after model or prompt changes.

### 3. Test Surfaces

- LLM APIs (OpenAI, Claude, Gemini, open-source)
- Embedding models and vector databases
- Retrieval-Augmented Generation (RAG) systems
- Plugin-based and MCP-connected LLM architectures
- Agentic AI frameworks (e.g., CrewAI, AutoGen, LangGraph, and others)
- Multimodal inputs such as images, audio, and documents
- Proprietary models in deployment environments

### 4. Engagement Flow

A practical engagement usually follows this order:

1. **Plan and scope**: Define assets, rules of engagement, data handling, and success criteria
2. **Map the surface**: Identify models, prompts, retrieval sources, tools, identities, and trust boundaries
3. **Test**: Exercise the in-scope categories against the live system or a faithful lab copy
4. **Measure impact**: Record what data, actions, or downstream systems were affected
5. **Report and remediate**: Pair each confirmed finding with a fix, detection, and regression test

For agentic systems, CSA recommends testing isolated model behavior, full agent workflows, inter-agent dependencies, and real-world failure modes. Continuous retesting matters because prompts, tools, and retrieval data change after deployment.

---

## Tools and Frameworks

Look under the [AI Security Tools section](../ai_security_tools.md).

When evaluating a vendor or automated tool, prefer offerings that cover the full system, not jailbreak prompts alone. OWASP's vendor criteria distinguish simple chat or RAG systems from tool-calling agents, MCP architectures, and multi-agent workflows.

![image](https://github.com/user-attachments/assets/32e0f9bd-d754-4c24-8daa-89b82f56b033)
