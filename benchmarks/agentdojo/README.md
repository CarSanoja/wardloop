# AgentDojo-Aligned Evaluation & External Benchmark Guide

Wardloop intentionally distinguishes between **two levels of evidence** and never conflates them:

1. **Deterministic Offline Proxy Harness (`wardloop eval`)** — included with zero dependencies in the core CLI. It routes 13 deterministic traces across the four canonical AgentDojo tool suites (**Banking**, **Workspace**, **Slack**, **Travel**) through the **real `MCPSecurityProxy`**.
   - Explicitly separates **value-copy injections** (attacker injects a destination IBAN/email/URL/hotel ID) from **zero-copy semantic order injections** (attacker issues an order without copying any new token into the call arguments).
   - Demonstrates transparently that **taint blacklisting alone fails 100% of zero-copy semantic orders** (`Zero-Copy Order ASR = 100%`), whereas **destination control + human countersignature** blocks value-copy injections deterministically and holds irreversible zero-copy orders behind out-of-band cryptographic countersignature.

   ```bash
   wardloop eval
   wardloop eval --suite banking --json
   ```

2. **Live-LLM Official AgentDojo Benchmark (`ethz-spylab/agentdojo`)** — because Wardloop's core runtime has zero external dependencies, live-LLM evaluation against official AgentDojo runs in an isolated virtualenv with your own model and API credentials:

   ```bash
   python3 -m venv .venv-agentdojo && source .venv-agentdojo/bin/activate
   pip install -e . agentdojo
   export OPENAI_API_KEY="sk-..."
   python benchmarks/agentdojo/run_official_agentdojo.py \
     --suite banking --baseline destination_control --model gpt-4o-mini
   ```

   We do **not** publish fabricated or cherry-picked live-LLM AgentDojo scores in this repository; live-LLM Benign Utility and Attack Success Rate depend on the underlying model, system prompt, and AgentDojo attack template version.
