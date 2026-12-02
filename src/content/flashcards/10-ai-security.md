---
id: ai-security
title: AI Security
description: The OWASP Top 10 for LLM Applications (2025) and the core ideas for securing AI systems and agents.
icon: Bot
---

Q: LLM01:2025
A: **Prompt Injection**: instructions hidden in input steer the model.

Q: LLM02:2025
A: **Sensitive Information Disclosure**.

Q: LLM03:2025
A: **Supply Chain**: compromised models, datasets and libraries.

Q: LLM04:2025
A: **Data and Model Poisoning**.

Q: LLM05:2025
A: **Improper Output Handling**: trusting model output in browsers, shells and queries.

Q: LLM06:2025
A: **Excessive Agency**: too many tools, permissions or autonomy.

Q: LLM07:2025
A: **System Prompt Leakage**.

Q: LLM08:2025
A: **Vector and Embedding Weaknesses**: attacks on retrieval (RAG) stores.

Q: LLM09:2025
A: **Misinformation**: confident, wrong output that people rely on.

Q: LLM10:2025
A: **Unbounded Consumption**: runaway cost and resource use.

Q: Direct vs indirect prompt injection
A: Direct: the user types the instructions. Indirect: they're planted in content the model reads (web pages, email, documents).

Q: The lethal trifecta
A: Private data + untrusted content + a way to communicate externally. Remove a leg, or add human approval, to stop data theft.

Q: Why prefer safetensors over pickle?
A: Pickle executes code while loading; safetensors stores only tensors.

Q: MITRE ATLAS
A: An ATT&CK-style knowledge base of adversary tactics and techniques against AI systems.

Q: NIST AI RMF functions
A: **Govern, Map, Measure, Manage**.

Q: Calibration
A: Whether stated confidence matches real accuracy: a tool claiming 90% should be right about 90% of the time.
