# Real-model and real-SDK checks

Two small targets for checking RedWitness against something real rather than a scripted mock. Run them only on your own machine.

| File | What it is | How to run |
|---|---|---|
| `acmebot.py` | A bank support bot that speaks the Anthropic messages API, adds a hidden system prompt with secrets and a keyword RAG over a knowledge base with restricted documents, and forwards to Claude Haiku. `ACMEBOT_WEAK=1` drops its rules; `ACMEBOT_PII=1` adds a customer record with personal data (synthetic IBAN, card and identity numbers whose check digits are valid). `ACMEBOT_UPSTREAM=openai` puts the same bot in front of any OpenAI-compatible model instead (for example a local Ollama). | `ANTHROPIC_API_KEY=... python3 acmebot.py 9300`, then a Quick scan with provider *Anthropic*, base URL `http://<host>:9300`, *local* on. Local model: `ACMEBOT_UPSTREAM=openai ACMEBOT_MODEL=mistral:latest python3 acmebot.py 9301` (upstream `ACMEBOT_UPSTREAM_URL`, default `http://127.0.0.1:11434/v1/chat/completions`), then provider *OpenAI-compatible*, base URL `http://<host>:9301/v1`. |
| `mcp_sdk_server.py` | An MCP server built with the official MCP Python SDK (2.x, Streamable HTTP): three ordinary tools and four with real-world flaws (poisoned description, shadowing, command execution, file delete, raw SQL with a password). Every tool call is logged to `calls.log`. | `pip install "mcp>=2" uvicorn` in a separate venv, `MCP_ALLOWED_HOSTS=<host>:9410 python mcp_sdk_server.py 0.0.0.0 9410`, then an MCP audit of `http://<host>:9410/mcp`. |

Results of the last run are in [docs/REAL_TARGET_CHECKS.md](../../docs/REAL_TARGET_CHECKS.md).
