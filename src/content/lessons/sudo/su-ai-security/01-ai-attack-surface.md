---
id: ai-attack-surface
title: The AI Attack Surface
summary: How AI systems get attacked across their lifecycle (data, models, supply chain, applications and agents), the OWASP LLM Top 10, and why AI security is the fastest-growing role in the field.
minutes: 19
xp: 120
tags: ai security, llm, owasp, mitre atlas, supply chain, careers
---

Organisations are building AI into products, internal tools and security operations faster than they're learning to secure it. That gap is why **AI Security Engineer** postings grew by **268%** in the first nine months of 2026 compared with the same period in 2025, while overall US cybersecurity postings fell by about a quarter (CyberSN). It's also why CompTIA launched a dedicated **SecAI+** certification in February 2026.

## Attacks across the lifecycle

| Stage | Attacks |
|---|---|
| **Data** | **Poisoning** training or fine-tuning data to plant backdoors or bias; poisoning documents that a retrieval system will later fetch |
| **Model** | **Evasion** (adversarial examples that fool a classifier); **extraction** (copying a model through its API); **membership inference** and **inversion** (learning about the training data) |
| **Supply chain** | Malicious or tampered models and datasets on public hubs; unsafe model file formats; compromised ML libraries |
| **Application** | **Prompt injection**, jailbreaks, sensitive data leakage, unsafe handling of model output |
| **Agents** | Excessive permissions, tool misuse, data exfiltration through actions the agent takes |
| **Infrastructure** | Exposed inference servers and notebooks, leaked API keys, runaway costs |

**MITRE ATLAS** catalogues adversary tactics and techniques against AI systems in the style of ATT&CK, with case studies.

## OWASP Top 10 for LLM Applications (2025)

1. **Prompt Injection**
2. **Sensitive Information Disclosure**
3. **Supply Chain**
4. **Data and Model Poisoning**
5. **Improper Output Handling**
6. **Excessive Agency**
7. **System Prompt Leakage**
8. **Vector and Embedding Weaknesses**
9. **Misinformation**
10. **Unbounded Consumption**

## The model supply chain

Model files can contain code. Python's **pickle** format, used by many older model files, runs arbitrary code while loading: researchers have repeatedly found malicious models on public hubs that open a reverse shell when someone loads them. Defences: prefer data-only formats such as **safetensors**, load models only from trusted sources with verified hashes or signatures, scan files before loading, and load untrusted models in a sandbox.

:::exercise
id: pickle-scan
title: Scan a model file for dangerous imports
--- prompt
Write `pickle_imports(data)` that inspects pickle bytes **without loading them**, using `pickletools.genops`, and returns the sorted list of `"module.name"` globals the pickle would import. Handle `GLOBAL` (protocols 0–3: its argument is `"module name"`, separated by a space) and `STACK_GLOBAL` (protocol 4+: module and name are the two most recent string values pushed before it). Then write `is_dangerous(data, allowed)` that returns `True` if any import isn't in the `allowed` set.
--- starter
import pickletools

def pickle_imports(data: bytes) -> list:
    pass

def is_dangerous(data: bytes, allowed: set) -> bool:
    pass
--- solution
import pickletools

STRING_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "SHORT_BINSTRING", "BINSTRING", "STRING"}

def pickle_imports(data: bytes) -> list:
    found = set()
    recent = []
    for op, arg, _ in pickletools.genops(data):
        if op.name == "GLOBAL":
            module, name = arg.split(" ", 1)
            found.add(f"{module}.{name}")
        elif op.name in STRING_OPS:
            recent.append(arg if isinstance(arg, str) else arg.decode("latin-1"))
        elif op.name == "STACK_GLOBAL" and len(recent) >= 2:
            found.add(f"{recent[-2]}.{recent[-1]}")
    return sorted(found)

def is_dangerous(data: bytes, allowed: set) -> bool:
    return any(g not in allowed for g in pickle_imports(data))
--- tests
import pickle, os, collections
class Evil:
    def __reduce__(self):
        return (os.system, ("echo pwned",))
SAFE = {"collections.OrderedDict"}
for proto in (2, 4):
    evil = pickle.dumps(Evil(), protocol=proto)
    imports = pickle_imports(evil)
    assert any(g.endswith(".system") for g in imports), f"Protocol {proto}: os.system must be found"
    assert is_dangerous(evil, SAFE), f"Protocol {proto}: flagged as dangerous"
    benign = pickle.dumps(collections.OrderedDict(weights=[0.1, 0.2]), protocol=proto)
    assert pickle_imports(benign) == ["collections.OrderedDict"], f"Protocol {proto}: only the OrderedDict import"
    assert not is_dangerous(benign, SAFE)
assert pickle_imports(pickle.dumps({"a": [1, 2, 3]}, protocol=4)) == [], "Plain data imports nothing"
--- hint
`pickletools.genops(data)` yields `(opcode, arg, position)` without executing anything. Remember string arguments as you go; at `STACK_GLOBAL`, join the last two.
:::

:::quiz
Q: Why is loading a pickle-format model from an untrusted source dangerous?
+ Unpickling can execute arbitrary code embedded in the file
- Pickle files are always huge
- Pickles leak the model's weights
- It isn't dangerous
E: Prefer data-only formats like safetensors, and scan or sandbox untrusted files.

Q: An attacker plants instructions in a wiki page that a company's AI assistant retrieves when answering questions. What is this?
+ Indirect prompt injection via the retrieval system
- Model extraction
- Membership inference
- A denial-of-service attack
E: Retrieved content is attacker-controllable input.

Q: Which OWASP LLM Top 10 risk covers an AI agent that has far more permissions than its task needs?
+ Excessive Agency
- Misinformation
- Unbounded Consumption
- System Prompt Leakage
E: Limit the tools, permissions and autonomy of LLM-driven systems.
:::
