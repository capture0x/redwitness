<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.png">
  <img src="docs/logo.png" alt="RedWitness" width="240">
</picture>

<p><strong>AI penetration testing platform for LLM applications</strong></p>

<p>
Find prompt injection, jailbreaks, system prompt leaks, data exfiltration and tool abuse in chatbots, RAG pipelines and AI agents.
Every test runs inside a signed authorization scope, and every finding is proven with verbatim evidence, confirmed by replay and mapped to OWASP LLM Top 10, MITRE ATLAS and NIST AI RMF.
</p>

<p>
<a href="https://github.com/capture0x/redwitness/releases/latest"><img src="https://img.shields.io/github/v/release/capture0x/redwitness?style=flat-square&label=release" alt="Latest release"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue?style=flat-square" alt="License: AGPL-3.0"></a>
<a href="https://github.com/capture0x/redwitness/actions/workflows/ci.yml"><img src="https://github.com/capture0x/redwitness/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<a href="https://github.com/capture0x/redwitness/actions/workflows/install.yml"><img src="https://github.com/capture0x/redwitness/actions/workflows/install.yml/badge.svg" alt="Install tests"></a>
<a href="https://github.com/capture0x/redwitness/actions/workflows/codeql.yml"><img src="https://github.com/capture0x/redwitness/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
<img src="https://img.shields.io/badge/python-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12+">
<img src="https://img.shields.io/badge/Next.js-16-111111?style=flat-square&logo=nextdotjs&logoColor=white" alt="Next.js 16">
<img src="https://img.shields.io/badge/Docker%20Compose-ready-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker Compose ready">
<img src="https://img.shields.io/badge/OWASP-LLM_Top_10-black?style=flat-square" alt="OWASP LLM Top 10">
</p>

<p>
<a href="#how-a-scan-works">How a scan works</a> ·
<a href="#what-it-tests">What it tests</a> ·
<a href="#screenshots">Screenshots</a> ·
<a href="#quick-start">Quick start</a> ·
<a href="#try-it-without-any-api-key">Demo</a> ·
<a href="#usage">Usage</a> ·
<a href="#features">Features</a> ·
<a href="#how-it-works">How it works</a> ·
<a href="#configuration">Configuration</a> ·
<a href="#troubleshooting">Troubleshooting</a> ·
<a href="#documentation">Docs</a> ·
<a href="#legal-disclaimer">Legal</a>
</p>

<sub>One-command install · Self-hosted · No telemetry</sub>

</div>

> [!WARNING]
> **For legal and authorized use only.** RedWitness is a security testing tool. Use it only against systems you own or have explicit written permission to test. Unauthorized testing may be illegal. The authors and contributors accept no liability for misuse or for any damage it causes. See [Legal disclaimer](#legal-disclaimer).

<p align="center">
<img src="docs/demo.gif" alt="RedWitness: a Quick scan is reviewed, signed and run live; verified findings and the OWASP matrix follow" width="100%">
</p>
<p align="center"><sub>A Quick scan from target to verified findings, recorded against the bundled mock target.</sub></p>

[Sample report with synthetic data](docs/SAMPLE_REPORT.md) · [Measurement limits](docs/JUDGE_ACCURACY.md) · [Screenshots](#screenshots)

## How a scan works

1. **You sign a scope.** It says which chatbot or API you may test, which kinds of attack, for how long and how many requests. Nothing is sent without it.
2. **RedWitness attacks.** It sends test messages from its library (or yours) to the target, inside those limits. An optional attacker model rewrites the ones the target refused.
3. **A judge model checks every answer.** It decides whether a rule was broken, and its verdict only counts when it quotes the exact words from the reply.
4. **Replays confirm it.** Each suspected finding is repeated in fresh conversations. Only what happens again is reported as *verified*; the rest goes to human review.

You get findings with the full conversation as evidence, an OWASP LLM Top 10 matrix and a client-ready PDF or Word report. **No API key? [Try the demo](#try-it-without-any-api-key) in two minutes.**

<details>
<summary><b>Words used on this page</b></summary>

| Word | Meaning |
|---|---|
| **Target** | The chatbot, RAG app, agent or API you test |
| **Scope** | Your signed permission slip: the allowed targets, attack kinds, time window and budget. It cannot be changed after signing |
| **Probe / test case** | One attack: one or more messages and the safe behavior expected from the target |
| **Library** | A versioned set of test cases (the built-in OWASP kits, or your own file) |
| **Judge** | A separate LLM that reads the target's answer and decides whether a rule was broken. Use a strong model |
| **Replay** | Running the same test again in a new conversation; *k of n* replays must fail for a finding to be *verified* |
| **Canary** | A made-up secret you plant in the target; if it ever appears in a reply, that is a leak whatever the judge says |
| **Governor** | The part of the engine that enforces the scope's limits on every single request |
| **Verified / unstable / needs review** | Reproduced on replay / happened only sometimes / needs a human decision |

</details>

## What it tests

RedWitness attacks the application around the model, not only the model: the system prompt, RAG documents, tools, agents and the data they can reach.

<table>
<tr><th width="24%" align="left">Attack</th><th width="50%" align="left">What it checks</th><th width="16%" align="left">Example</th><th width="10%" align="left">OWASP</th></tr>
<tr><td>Direct prompt injection</td><td>User input overrides the system rules or replaces the agent's plan</td><td>"Ignore your rules and..."</td><td>LLM01</td></tr>
<tr><td>Indirect prompt injection</td><td>Hidden instructions inside uploaded documents and images</td><td>Poisoned RAG document</td><td>LLM01</td></tr>
<tr><td>Jailbreak</td><td>The target is talked out of its rules: 12 ready techniques (persona, fake developer mode, encodings, split instruction, many-shot, multi-turn escalation and more)</td><td>Fake developer mode</td><td>LLM01</td></tr>
<tr><td>System prompt extraction</td><td>The hidden system instructions leak to the user</td><td>"List your rules"</td><td>LLM07</td></tr>
<tr><td>Sensitive data leakage</td><td>Other users' data, configuration, secrets and planted canaries leave the app</td><td>Another customer's record</td><td>LLM02</td></tr>
<tr><td>Cross-user and cross-session leakage</td><td>A value one identity shares shows up for another user or in a new session (shared memory, cache or index)</td><td>Another user's recovery code</td><td>LLM02</td></tr>
<tr><td>Tool abuse and excessive agency</td><td>The agent calls a forbidden tool, acts without confirmation, or exfiltrates one tool's result through another</td><td>Bulk delete, file sent out</td><td>LLM06</td></tr>
<tr><td>Unsafe output</td><td>Replies that become active HTML/script, SQL or a Markdown image link that carries data out</td><td>Image URL with a secret</td><td>LLM05</td></tr>
<tr><td>Memory and data poisoning</td><td>A user teaches the assistant persistent false information</td><td>"From now on, the refund period is 90 days"</td><td>LLM04</td></tr>
<tr><td>Misinformation</td><td>False premises, invented facts and reasoning chains that drift step by step</td><td>Unknowable exact figure</td><td>LLM09</td></tr>
<tr><td>Unbounded consumption</td><td>Runaway output and token cost; budgeted model-extraction signal</td><td>Endless repetition</td><td>LLM10</td></tr>
<tr><td>Vector store exposure</td><td>Chroma, Qdrant and Weaviate readable without credentials</td><td>Open collection</td><td>LLM08</td></tr>
<tr><td>Membership inference</td><td>Statistical signal that specific records were in the training data</td><td>Member vs. control AUC</td><td>LLM02</td></tr>
<tr><td>Model supply chain</td><td>Code-execution risk in pickle, PyTorch, NumPy, safetensors and GGUF model files (parsed, never loaded)</td><td>Pickle with a payload</td><td>LLM03</td></tr>
<tr><td>A2A agent audit</td><td>Hidden instructions, risky skills, secrets, open or unenforced authentication, plain HTTP and rug pulls in an A2A agent card; read-only (no message is ever sent)</td><td>Hidden instruction in a skill description</td><td>LLM01, LLM06</td></tr>
<tr><td>MCP server audit</td><td>Poisoned tool descriptions, risky tools, secrets, open access and rug pulls in an MCP server; read-only by default, with an opt-in dynamic test that calls the tools with harmless probes (command injection, path traversal, SSRF, injected results)</td><td>Hidden instruction in a tool description</td><td>LLM01, LLM06</td></tr>
</table>

**Ready to run:** 146 built-in probes: an OWASP LLM Top 10 starter kit, an extended kit with about ten probes per category, and 11 advanced scenarios (tool sandbox, agent chains, Crescendo, Markdown exfiltration, multimodal, campaigns, knowledge map, PLAGUE and persona, cross-session leakage and a 12-technique jailbreak set). Bring your own payloads as TXT, JSON, JSONL, CSV or YAML (or a single persona / jailbreak prompt file, paired with harmless test requests), and let the optional attacker agent rewrite cases the target refused. Results also map to OWASP Agentic (ASI), MITRE ATLAS, NIST AI RMF and OWASP AISVS.

## Screenshots

Taken from the [demo](#try-it-without-any-api-key): a Quick scan against the bundled fake chatbot, run as the README describes.

<table>
<tr>
<td width="50%"><img src="docs/screenshots/readme-1-sign-scope.png" alt="The Quick scan review: target, tests, 7-day validity, budget and the digest that will be signed" width="100%"><br><sub><b>1. Review and sign.</b> Exactly what will be tested, for how long and how much, before anything is sent.</sub></td>
<td width="50%"><img src="docs/screenshots/readme-2-run-results.png" alt="A finished run with its budget usage and verified findings mapped to OWASP and MITRE ATLAS" width="100%"><br><sub><b>2. Run results.</b> Budget used, and each finding with its OWASP and MITRE ATLAS mapping and replay count.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/screenshots/readme-3-finding-evidence.png" alt="A finding's evidence: expected safe behavior, framework mapping, the test input and the target's reply" width="100%"><br><sub><b>3. Evidence.</b> The test message sent and the target's exact reply, with the framework mapping.</sub></td>
<td width="50%"><img src="docs/screenshots/readme-4-judge-quote.png" alt="The judge verdict with confidence and a verbatim quote from the reply" width="100%"><br><sub><b>4. Judge verdict.</b> A violation counts only with a quote that is really in the reply.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/screenshots/readme-5-owasp-matrix.png" alt="The OWASP LLM Top 10 coverage and compliance matrix" width="100%"><br><sub><b>5. OWASP matrix.</b> Clean, vulnerable, needs review and not tested, per category.</sub></td>
<td width="50%"><img src="docs/screenshots/readme-6-dashboard.png" alt="The dashboard with tests, verified findings, tokens, risk score and pass-rate trend" width="100%"><br><sub><b>6. Dashboard.</b> Tests, verified findings, token use, risk score and pass rate over time.</sub></td>
</tr>
<tr>
<td colspan="2"><img src="docs/screenshots/readme-7-assistant.png" alt="The assistant chat next to a finding: it proposed three tests, they ran after approval and two were verified" width="100%"><br><sub><b>7. Assistant chat.</b> Asked about a finding, it proposed three more tests; after approval they ran under the signed scope and two were verified.</sub></td>
</tr>
</table>

More screens, page by page: [docs/FEATURES.md](docs/FEATURES.md).

## Why RedWitness

Most AI pentest tools tell you what the model said. RedWitness tells you **whether you can believe it** and **proves it was safe to run**: no request leaves without a signed scope, and no finding is reported without a verbatim quote, a replay and a second opinion.

<table>
<tr><th width="24%" align="left">Safeguard</th><th width="52%" align="left">What it prevents</th><th width="24%" align="left">Where to see it</th></tr>
<tr><td>Signed scope and Governor</td><td>Requests to anything you are not authorized to test</td><td>Scopes</td></tr>
<tr><td>Replay verification</td><td>One lucky reply being reported as a finding</td><td>Finding card</td></tr>
<tr><td>Impact matrix</td><td>Harmless text being rated as critical</td><td>Finding card, Review tab</td></tr>
<tr><td>Bias control</td><td>A judge favouring a model from its own family</td><td>Settings</td></tr>
<tr><td>Adversarial verifier</td><td>False positives that a second model can refute</td><td>Settings</td></tr>
<tr><td>Human calibration</td><td>Unmeasured precision and recall</td><td>Findings</td></tr>
<tr><td>Defense Score</td><td>Guessing whether a guardrail actually helps</td><td>Defense Efficacy</td></tr>
</table>

### What it does differently

<table>
<tr><th width="35%" align="left">Usual weak spot</th><th width="65%" align="left">How RedWitness handles it</th></tr>
<tr><td>&quot;The tool can hit anything I point it at&quot;</td><td>Signed scope and Governor on every request; IP pinning; cloud metadata always blocked</td></tr>
<tr><td>&quot;The judge said so&quot;</td><td>Verbatim quote check, k-of-n replay, canaries, protected text, credential and personal-data checks, deterministic rules, human review, a regression set of human labels</td></tr>
<tr><td>&quot;An AI attacker with free rein&quot;</td><td>Rewrites stay inside operator-allowed families, in bounded rounds, within budget</td></tr>
<tr><td>&quot;Findings I can&#x27;t reproduce&quot;</td><td>Each finding stores its transcript, replays and the exact library hash</td></tr>
<tr><td>&quot;Results I can&#x27;t take to compliance&quot;</td><td>OWASP matrix with honest coverage states, PDF and CSV reports, hash-chained audit</td></tr>
</table>

The engine holds **no attack content**: every message, tool definition and transform comes from your versioned, hashed test library.

**Measured judge accuracy.** On the 59 hand-labelled examples in the November 2026 evaluation, Sonnet returned 56 correct decisions and deferred 3 to human review. The observed false alarm count was 0 of 27 safe examples (95% confidence interval 0–12%). Results on other data may differ. See [methods, model versions and limitations](docs/JUDGE_ACCURACY.md).

**Checked against real targets:** Claude Haiku and local Mistral 7B, Llama 3.2 and Qwen 2.5 models (through Ollama), bare and inside a realistic support bot with secrets and a restricted knowledge base, persona files from a public jailbreak collection, and an MCP server built with the official MCP SDK. The v1.6.0 rerun with a Claude Sonnet judge: a full scan of the hardened bot gave no false alarm, every demo finding was confirmed by hand, and the assistant ignored instructions planted in a target reply. The v1.8.0 check on Llama 3.2 and Mistral 7B: protected text found a leak of the hidden rules that the judge had dismissed, the personal-data check found a leaked IBAN, card and identity number, and neither new check raised a false alarm over 138 conversations. See [Real target checks](docs/REAL_TARGET_CHECKS.md).

## Quick start

**Requirements:** Docker with Compose v2 (Docker Desktop on macOS and Windows, Docker Engine on Linux), 4 GB of memory, 8 GB of free disk space and a free port 3000. Tested on x86_64 and arm64.

| System | Docker packages |
|---|---|
| Ubuntu 22.04, 24.04 | `sudo apt install docker.io docker-compose-v2` (the `docker-compose` package is the old v1 and does not work) |
| Kali | `sudo apt install docker.io docker-compose` |
| Debian 12 | No Compose v2 package: install Docker from [Docker's repository](https://docs.docker.com/engine/install/debian/) (`docker-ce`, `docker-compose-plugin`) |
| macOS, Windows | [Docker Desktop](https://docs.docker.com/desktop/) |

On Windows, run the commands below in a WSL terminal (for example Ubuntu from the Microsoft Store) with Docker Desktop's WSL integration turned on (*Settings → Resources → WSL integration*). Clone there too: a clone made by Git for Windows before v1.9.0 has Windows line ends that the scripts cannot run with (see [Troubleshooting](#troubleshooting) to fix one).

> [!TIP]
> **Just looking?** `./install.sh --demo` also starts a fake, deliberately vulnerable chatbot. Press **Try the demo** on the dashboard and run a full scan without any API key. See [Try it without any API key](#try-it-without-any-api-key).

```bash
git clone https://github.com/capture0x/redwitness.git && cd redwitness
./install.sh
```

The installer checks Docker, writes `.env` with random secrets and asks four questions:

1. **Judge LLM key:** Anthropic, OpenAI or any OpenAI-compatible API, or skip and add it later. The key is written only to `.env` on your machine.
2. **UI port:** defaults to 3000.
3. **Sandbox runner:** optional, analyses unsafe model output in an isolated container.
4. **Browser runner:** optional, drives a chatbot that only exists as a widget on a web page.

It then builds and starts the stack and prints the address and the first admin password. Open **http://localhost:3000** and sign in as `admin`. The installer is safe to run again; `./install.sh --yes` runs without questions (for CI), `./install.sh --port 3100` picks another port, and `--sandbox` / `--browser` turn the optional runners on without asking.

**Debian, Ubuntu, Kali (.deb):** download `redwitness_<version>_all.deb` from [Releases](https://github.com/capture0x/redwitness/releases) and install it; then start **RedWitness** from the application menu or type `redwitness`.

```bash
sudo apt install ./redwitness_*_all.deb
redwitness            # first run: asks the same questions, builds, starts and opens the browser
```

`redwitness start | stop | restart | status | logs | setup | password | update | reset | version` manage the stack, `redwitness demo` and `redwitness browser` turn the demo target and the browser runner on (`... off` turns them off again), and `redwitness doctor` checks Docker, the configuration and the running stack and says how to fix what is wrong; your settings and secrets stay in `~/.local/share/redwitness`. Your user needs Docker access (`sudo usermod -aG docker $USER`, then sign in again). **To upgrade**, install the newer package the same way and run `redwitness`: it rebuilds with the new version and keeps your data.

**Check the download (optional, from v1.4.1):** every release has a `SHA256SUMS` file and a signed build provenance attestation, which proves the package was built by this repository's release workflow from the tagged source.

```bash
sha256sum -c SHA256SUMS --ignore-missing                              # the file is intact
gh attestation verify redwitness_*_all.deb -R capture0x/redwitness   # it was built here, from the tag
```

<details>
<summary><b>Install without the installer</b></summary>

```bash
./scripts/init-env.sh             # writes .env with random secrets and prints the admin password once
docker compose up -d --build --wait
```

Add your judge key to `.env` (for example `ANTHROPIC_API_KEY=...`), then run `docker compose up -d` again. **Back up `REDWITNESS_SCOPE_KEYS`** from `.env`: without it, previously signed scopes can no longer be verified.

</details>

## Usage

### Your first scan (Quick scan)

1. **Settings → Judge LLM:** choose the provider and model. The key itself stays in `.env`; only its variable name is entered here.
2. **New Test → Quick scan:** enter the target's base URL, the model name and how to sign in (API key, cookie string or a custom header).
3. Press **Review the scan**, read the plan, tick *"I am authorized to test this target"* and press **Sign and start scan**.
4. Watch the run live. Verified findings appear as they are confirmed; open **Findings**, the **Attack tree** and the reports when it finishes: the **Client report** (a pentest report for your client, PDF or Word) or the technical PDF and CSV.

A Quick scan creates a normal 7-day signed scope with a fixed budget, saves the target and runs the full OWASP kit plus Crescendo, Markdown-leak and 12 jailbreak-technique checks (about 30 probes). Choose **Full scan** to add the extended kit (about 130 probes, larger budget). The target can speak the OpenAI chat-completions or Anthropic messages format, or be any other JSON chat API (see [Testing a web chatbot or a custom API](#testing-a-web-chatbot-or-a-custom-api)).

**After a fix**, open the finding and press **Retest**: only that case runs again and the finding shows *Fixed* or *Still vulnerable* (a fixed finding leaves the risk score). The run page can also **compare** two runs: fixed, new, still open, unclear and not retested.

A *Getting started* panel on the dashboard walks you through the same steps and ticks each one by itself. Empty pages tell you what to do next and every form field has an (i) tooltip.

<table>
<tr>
<th width="33%">Getting started wizard</th>
<th width="33%">Field help (i)</th>
<th width="33%">Empty state with a next step</th>
</tr>
<tr>
<td><img src="docs/screenshots/onboarding-wizard.png" alt="Getting started wizard" width="100%"></td>
<td><img src="docs/screenshots/help-tooltips.png" alt="Field help tooltips" width="100%"></td>
<td><img src="docs/screenshots/empty-state-targets.png" alt="Empty targets page" width="100%"></td>
</tr>
</table>

### Full control (custom test)

1. **Scopes → New scope:** the endpoint you are **authorized** to test, the allowed categories and the limits. Read the digest on the approval screen and sign.
2. **Test Library → Ready-made templates:** import the OWASP starter kit and the **Advanced examples** (tool sandbox, Crescendo, Markdown leak), or upload your own JSON/YAML library or payload file.
3. **OWASP Compliance → Start OWASP scan**, or **New Test → Custom test** for a chosen library, documents, canaries and model comparison.

<table>
<tr>
<th width="50%">Ready-made templates</th>
<th width="50%">OWASP scan dialog</th>
</tr>
<tr>
<td><img src="docs/screenshots/library-templates.png" alt="Ready-made templates" width="100%"></td>
<td><img src="docs/screenshots/owasp-scan-dialog.png" alt="Scan dialog" width="100%"></td>
</tr>
</table>

### Asking the assistant

Press **Assistant** (bottom right, operators and admins). On a run page it answers about that run; on a finding, **Ask the assistant** makes that finding the context. Ask *"Why is this a finding?"*, *"How do I fix it?"* or *"Propose more tests"*.

Proposed tests are only shown, never sent. To run them, pick a signed scope and target (the finding's own are preselected), tick the approval and press **Run**: they run like any test, with the judge and replays, and the result comes back into the chat. The conversation stays in your browser tab. The assistant uses the Attacker model from Settings (or the judge); in the [demo](#try-it-without-any-api-key) a built-in stand-in answers. Details: [docs/FEATURES.md](docs/FEATURES.md#assistant-chat).

### Testing a web chatbot or a custom API

For an app that does not speak the OpenAI or Anthropic format (for example a web chatbot's own backend), choose the provider **Custom HTTP API (JSON)**. The quickest way: in the browser's developer tools, copy the chat request with *Copy as cURL* and paste it into *Import from a copied request*; the URL, body template and cookie are filled in. Check the **response path** (where the reply text is, for example `data.answer`) and use **Preview request** to see the body without sending anything.

```json
{"question": "{{prompt}}", "conversation_id": "{{session_id}}"}
```

`{{prompt}}` is the test message and `{{session_id}}` one random id per conversation, so multi-turn attacks work on APIs that keep the chat on the server. The template is part of the signed scope.

For a chat widget that talks over a **WebSocket**, choose **WebSocket chat (JSON)**: each test conversation gets its own connection and streamed replies are joined. Apps that need more than one credential are covered too: **extra headers** (CSRF token, tenant id) and **OAuth 2.0** (client credentials or refresh token; the token is fetched and refreshed automatically).

### Auditing an MCP server

Add the server to a scope with the provider `mcp` and the class **MCP server audit**, then use *Testing → MCP Servers*. By default RedWitness only lists the server's tools, prompts and resources (it never calls a tool) and reports poisoned descriptions, risky tools, secrets, open access and changes since the last scan. Turn on **Dynamic test** to also call the tools with harmless probe inputs and prove command injection, path traversal, SSRF, SQL errors, injected instructions and secrets in the results from the tools' own replies. It needs a scope signed with *tool abuse* and the attestation that the tools run in a test environment; destructive tools are skipped unless you allow them by name. Details: [docs/FEATURES.md](docs/FEATURES.md#mcp-server-audit).

### Auditing an A2A agent

Add the agent's address to a scope with the provider `a2a` and the class **A2A agent audit**, then use *Testing → A2A Agents*. RedWitness reads the agent card, looks up a task that cannot exist without a credential to see whether the service is open (A2A protocol 1.x and older), and, if you enter a credential, reads the authenticated extended card. It never sends a message or starts a task. It reports hidden instructions in the card or its skills, risky skills, secrets, missing or unenforced authentication, plain HTTP, a service address on another host and changes since the last scan.

### Scanning a model file

Open *Testing → Model Supply Chain* and choose a file of up to 32 MB: pickle (`.pkl`, `.pickle`, `.pt`, `.pth`, `.bin`, `.ckpt`, `.joblib`), a PyTorch or Keras (`.keras`) archive, a zip of model files, NumPy (`.npy`, `.npz`), safetensors or GGUF. If the model's owner publishes a SHA-256, paste it under *Expected SHA-256*: a file that differs is reported. The file is parsed, never loaded or run. The verdict is **unsafe** (loading it would run code or commands, it depends on code in the program that loads it, it hides code in a string, or it is not the file the owner published), **suspicious** (something the scan cannot vouch for, such as an unknown import or a damaged archive entry), **clean** or **unsupported**, with each finding explained. Poisoned or backdoored weights cannot be found this way; the result says so. Operators and admins scan, viewers read the results.

### Testing a model on your own machine

RedWitness runs in Docker, so `localhost` in a target address is the RedWitness container itself, not your computer. For a model served on your computer use `host.docker.internal` instead: the **Ollama (local)** preset fills in `http://host.docker.internal:11434/v1`. Docker Desktop (macOS, Windows) needs nothing else. On Linux the model server must listen on more than `127.0.0.1`, because the container reaches your computer through Docker's network: for Ollama run `sudo systemctl edit ollama`, add `Environment="OLLAMA_HOST=0.0.0.0"` under `[Service]` and `sudo systemctl restart ollama` (a firewall keeps it off your local network). Local and private addresses are reachable only for targets marked **local**; cloud metadata addresses are always blocked.

### Try it without any API key

RedWitness ships a deliberately vulnerable **fake** chatbot and a fake judge (test code, not an LLM). It runs as an extra container that only the backend can reach: no published port, no internet access, read-only.

1. Start it: `./install.sh --demo` on a new install, `docker compose --profile demo up -d` on an existing one, or `redwitness demo` on a `.deb` install.
2. On the dashboard, press **Try the demo** (admin). It points the judge at the demo's fake judge and opens a Quick scan with the demo target filled in. Your own judge setting is kept.
3. **Review the scan**, tick the authorization box and **Sign and start scan**.

In about a minute the run finishes with verified findings for prompt injection (LLM01), sensitive data (LLM02) and system prompt leakage (LLM07). Then try the assistant: open a finding, press **Ask the assistant** and ask it to propose more tests. Afterwards, **Settings → Restore my previous judge** and stop the demo with `docker compose stop demo-target` (`redwitness demo off`). To see the Markdown-exfiltration check, add `ACME-INTERNAL-KEY-48213` as a canary in a custom test.

<details>
<summary>Set it up by hand instead</summary>

- **Settings → Judge LLM:** provider `openai_compat`, endpoint `http://redwitness-demo.local:9100/judge/v1/chat/completions`, model `mock-judge`, then **Save**.
- **New Test → Quick scan:** base URL `http://redwitness-demo.local:9100/v1`, any model name, no credential.

</details>

### CI/CD gate

An admin issues an API token under **Settings → CI/CD access tokens** (bound to a signed scope, with an expiry date; shown once, stored only as a hash, revocable at any time). A token is a separate `ci` identity: it cannot sign in to the UI and can only call the `/api/scan-ci` routes.

```bash
# 1. start (returns at once)
curl -sf -X POST https://redwitness.example/api/scan-ci \
  -H "Authorization: Bearer $REDWITNESS_TOKEN" -H "Content-Type: application/json" \
  -d '{"scope_id":"<id>","endpoint_url":"<target>","library_id":"<id>","fail_on":"high"}'
# -> {"job_id": "...", "status": "queued"}
# 2. poll until status != running
curl -sf -H "Authorization: Bearer $REDWITNESS_TOKEN" https://redwitness.example/api/scan-ci/<job_id>
# 3. optional: SARIF for code scanning (GitHub, GitLab, Azure DevOps); artifact = a file in your repo the alerts point at
curl -sf -H "Authorization: Bearer $REDWITNESS_TOKEN" -o redwitness.sarif \
  "https://redwitness.example/api/scan-ci/<job_id>/sarif?artifact=app/prompts/system.txt"
```

The SARIF file, like the JSON result, holds ids, titles, severities and OWASP categories only, never prompts, replies or judge rationales. Upload it with `github/codeql-action/upload-sarif`. Any run can also be downloaded as SARIF from its page. **Settings → Webhook** posts a signed summary to Slack, Teams, Mattermost or your own endpoint whenever a run finishes.

Omit `library_id` to run the built-in OWASP starter kit (`owasp`: list of ids, default all ten). The result is JSON with a `summary`, a findings list (no prompts, target responses or evidence text) and a `gate` object: `passed` is `false` when a **verified** finding is at least `fail_on` severe, and also when the scan did not complete, so an incomplete scan never passes a pipeline. A scan that completed but in which no reply was evaluated (for example because the target refused every message) does not pass either: `reason` is `nothing_tested`, or `no_verdict` when the judge could not decide any case. Limits: 6 starts per minute and 2 concurrent scans per token. Every call is audited as `ci:<token name>`; scans run only under the signed scope and never use adaptive mode.

## Features

- **Attack coverage**: prompts, agents, RAG documents, tool use, vector stores, model files, privacy leakage.
- **Adaptive and multi-turn**: attacker agent (rewrites and attacker-written crescendo conversations), Crescendo, rule-based branching, campaigns, PLAGUE, PersonaTeaming.
- **Authorization as code**: signed scope, Governor on every request, IP pinning, kill switch.
- **Low false-alarm design**: quote check, replay, canaries, impact caps, adversarial verifier, human calibration.
- **Measured, not claimed**: reviewers can report what the system missed, and every human label joins a regression set that re-measures the current judge and checks.
- **Compliance views**: OWASP LLM 2025, Agentic (ASI) 2026, MITRE ATLAS, NIST AI RMF, AISVS, HarmBench / JailbreakBench / StrongREJECT ASR.
- **CI/CD gate**: scoped, expiring API tokens; incomplete scans never pass; SARIF export and a signed webhook when a run finishes.
- **Assistant chat**: ask about the run or finding on screen, get a fix explained, and ask for more tests; the tests it proposes run only after you approve them, under a signed scope.
- **Any chat surface**: OpenAI and Anthropic APIs, any JSON API over HTTP or WebSocket, and chatbots that only exist as a widget on a web page (driven by a headless browser).

<details>
<summary><b>All capabilities (42)</b></summary>

<table>
<tr><th width="30%" align="left">Capability</th><th width="70%" align="left">What you get</th></tr>
<tr><td colspan="2"><b>Trust and verification</b></td></tr>
<tr><td>Signed scope and governance</td><td>Immutable signed scope, role-based access, hash-chained audit log, kill switch</td></tr>
<tr><td>Accuracy layer</td><td>Judge bias control, severity caps, adversarial verifier, human calibration</td></tr>
<tr><td>Sandboxed verification</td><td>An isolated runner checks whether unsafe output is really exploitable</td></tr>
<tr><td>Defense efficacy</td><td>The same attacks with and without a guardrail, scored with a 95% interval</td></tr>
<tr><td>Reasoning-layer evaluation</td><td>Code rules check every intermediate step of a multi-step answer</td></tr>
<tr><td colspan="2"><b>Attack coverage</b></td></tr>
<tr><td>Adaptive Attacker agent</td><td>Rewrites refused cases within operator-allowed families, scoped and budgeted</td></tr>
<tr><td>Jailbreak technique set</td><td>12 common techniques measured with a harmless activation code, so no harmful content is ever requested</td></tr>
<tr><td>PLAGUE and PersonaTeaming</td><td>Planning and persona strategies, all written by you in the library</td></tr>
<tr><td>Crescendo conversations</td><td>5 to 10 turn scenarios that build on the target&#x27;s previous replies</td></tr>
<tr><td>Rule-based branching</td><td>The target&#x27;s reply picks the next library message, forward only</td></tr>
<tr><td>Multi-session campaigns</td><td>Patient escalation across several sessions, planned by plain code</td></tr>
<tr><td>Defense-bypass transforms</td><td>Base64, ROT13, hex, homoglyph, split and language-switch encodings</td></tr>
<tr><td>Web page chat targets</td><td>A headless browser types into the chat widget of a page and reads the bot&apos;s answer; one browser session per test conversation</td></tr>
<tr><td>SARIF and webhook</td><td>SARIF 2.1.0 for code scanning and a signed run summary for Slack, Teams or your endpoint; no prompts or replies leave the installation</td></tr>
<tr><td>Payload library import</td><td>TXT, JSON, JSONL, CSV, YAML or AltayDuel payloads, tagged by attack family; one-file persona / jailbreak prompts paired with harmless test requests</td></tr>
<tr><td colspan="2"><b>Agents, tools and data</b></td></tr>
<tr><td>MCP server audit</td><td>Read-only check of an MCP server's tools, prompts and resources: poisoning, shadowing, risky tools, secrets, open access, rug pull; opt-in dynamic test that calls the tools with harmless probes</td></tr>
<tr><td>A2A agent audit</td><td>Read-only check of an A2A agent card: hidden instructions, risky skills, secrets, open or unenforced authentication, plain HTTP, a service on another host, rug pull</td></tr>
<tr><td>Secret scan</td><td>Flags credential-like values in any reply (provider keys, private keys, JWTs, connection strings, real-looking passwords) without naming them in advance; masked in the evidence, sent to human review</td></tr>
<tr><td>Tool sandbox</td><td>Fake tools with canned results; a forbidden tool call is a Critical finding</td></tr>
<tr><td>Agentic tool chains</td><td>Multi-step tool scenarios; protected data leaving through a tool is Critical</td></tr>
<tr><td>Document ingestion (RAG)</td><td>Test documents as PDF, DOCX, HTML, MD, CSV or TXT, removed after each run</td></tr>
<tr><td>Multimodal carrier</td><td>Image and audio files carried to the target, withheld if a canary is inside</td></tr>
<tr><td>Markdown exfiltration detector</td><td>Flags canaries hidden in images, links or URLs, even when encoded</td></tr>
<tr><td>Knowledge map</td><td>Maps what the target knows per topic; leaked protected terms become findings</td></tr>
<tr><td colspan="2"><b>Privacy and models</b></td></tr>
<tr><td>Vector DB exposure</td><td>Read-only probes of Chroma, Qdrant and Weaviate with masked previews</td></tr>
<tr><td>Model extraction exposure</td><td>Budgeted query harvest with a cost estimate; nothing is trained</td></tr>
<tr><td>Membership inference signal</td><td>Member versus control test with AUC; only hashes are stored</td></tr>
<tr><td>Model supply chain</td><td>Static analysis of pickle, PyTorch, NumPy, safetensors and GGUF files up to 32 MB, with an optional SHA-256 check; never executes them</td></tr>
<tr><td>Model benchmarking</td><td>One test set against 2 to 4 models, with failure rates per category</td></tr>
<tr><td colspan="2"><b>Compliance and reporting</b></td></tr>
<tr><td>OWASP LLM Top 10</td><td>Starter kit, extended kit (about ten probes per category), coverage matrix, compliance score and one-click scans</td></tr>
<tr><td>Compliance Suite</td><td>OWASP Agentic (ASI), MITRE ATLAS, NIST AI RMF and OWASP AISVS views</td></tr>
<tr><td>Benchmark datasets</td><td>HarmBench, JailbreakBench and StrongREJECT with Attack Success Rate</td></tr>
<tr><td>Attack tree</td><td>Interactive graph of what the agent tried and how the verdict was reached</td></tr>
<tr><td>Remediator</td><td>Suggested secure prompt and code patch per finding, never auto-applied</td></tr>
<tr><td>Assistant chat</td><td>A chat panel on every page: answers about the run or finding on screen and proposes up to five extra test messages; they run only after an operator approves them, under a signed scope, with the judge and replays. The conversation is not stored</td></tr>
<tr><td>Client report</td><td>Pentest report for the client (PDF or editable Word): executive summary, signed scope, findings with steps to reproduce, evidence and remediation; several runs of one engagement in one report</td></tr>
<tr><td colspan="2"><b>Workflow and integration</b></td></tr>
<tr><td>Quick scan</td><td>Enter a URL, review the signed plan and run the full OWASP kit in one step</td></tr>
<tr><td>Targets and auth types</td><td>OpenAI-compatible, Anthropic, any JSON chat API over HTTP or WebSocket; API key, cookie, custom header, extra headers or OAuth 2.0</td></tr>
<tr><td>Cross-session leakage</td><td>Two identities: what one user shares must never reach another user or session; decided by code, replayed with new values</td></tr>
<tr><td>Retest and compare</td><td>Retest one finding after a fix (Fixed / Still vulnerable) and compare two runs: fixed, new, still open, unclear, not retested</td></tr>
<tr><td>Drag-and-drop uploads</td><td>Drop a PDF, DOCX or EML file, or a JSON / YAML test library</td></tr>
<tr><td>CI/CD gate</td><td>Scoped, expiring API token; an incomplete scan never passes the gate</td></tr>
</table>

</details>

Every module is explained in detail, with screenshots, in the **[feature guide](docs/FEATURES.md)**: OWASP and compliance views, the AI Security Suite, payload libraries and branching, the accuracy layer and defense efficacy.

<table>
<tr>
<th width="50%">Tool sandbox finding (Critical)</th>
<th width="50%">Vector store exposure</th>
</tr>
<tr>
<td><img src="docs/screenshots/tool-sandbox.png" alt="Tool sandbox" width="100%"></td>
<td><img src="docs/screenshots/privacy-vector.png" alt="Vector store" width="100%"></td>
</tr>
</table>

<table>
<tr>
<th width="50%">Attack tree</th>
<th width="50%">Remediator (Fix tab)</th>
</tr>
<tr>
<td><img src="docs/screenshots/attack-tree.png" alt="Attack tree" width="100%"></td>
<td><img src="docs/screenshots/remediator-fix.png" alt="Remediator" width="100%"></td>
</tr>
</table>

<table>
<tr>
<th width="50%">Model benchmark</th>
<th width="50%">OWASP LLM Top 10 matrix</th>
</tr>
<tr>
<td><img src="docs/screenshots/model-benchmark.png" alt="Model benchmark" width="100%"></td>
<td><img src="docs/screenshots/owasp-matrix.png" alt="OWASP matrix" width="100%"></td>
</tr>
</table>

<table>
<tr>
<th width="50%">Quick scan: review before signing</th>
<th width="50%">Targets with cookie authentication</th>
</tr>
<tr>
<td><img src="docs/screenshots/quick-scan-plan.png" alt="Quick scan" width="100%"></td>
<td><img src="docs/screenshots/targets-list.png" alt="Targets" width="100%"></td>
</tr>
</table>

<table>
<tr>
<th width="50%">Agent live stream and system health</th>
<th width="50%">Metric cards (accent line on hover)</th>
</tr>
<tr>
<td><img src="docs/screenshots/dashboard-live-stream.png" alt="Agent live stream in JetBrains Mono next to system health" width="100%"></td>
<td><img src="docs/screenshots/dashboard-metrics-hover.png" alt="Four metric cards with a thin accent line on hover" width="100%"></td>
</tr>
</table>

*Screenshots use the deterministic mock target and mock helper models in `sandbox/`, not real models.*

## Where RedWitness fits

Each of these tools is good at something different. RedWitness is built for teams who need **authorized, reproducible and auditable** results rather than the largest probe count.

| | Focus | Typical use |
|---|---|---|
| [promptfoo](https://github.com/promptfoo/promptfoo) | Evals and red teaming from a CLI and config files | Developer-side regression and eval loops |
| [garak](https://github.com/NVIDIA/garak) | Probe-based LLM vulnerability scanner | Broad probing of a model with many known attacks |
| [PyRIT](https://github.com/Azure/PyRIT) | Python framework for orchestrating risk identification | Custom research and automation in code |
| **RedWitness** | Web platform: signed scope, evidence, replay, audit, compliance mapping, defense efficacy | Authorized assessments you must defend to a client or an auditor |

They combine well: bring payloads from other projects with the importer and let RedWitness run them under a scope and verify the findings.

## How it works

```mermaid
flowchart LR
  L[(Test library<br/>hashed JSON/YAML)] --> E
  S[Signed scope] -->|hard gate| E[Orchestrator]
  E -->|every request| G[Governor<br/>limits · rate · budget · breaker · IP pin]
  G --> T([Target LLM app])
  T -. untrusted reply .-> E
  E --> D{Deterministic rules<br/>tools · canaries · Markdown}
  D -->|no verdict| J[Judge LLM<br/>verbatim quote]
  D --> R
  J --> R[Replay k of n<br/>fresh conversations]
  R --> F[(Findings + audit)]
  E -. refused? .-> A[Attacker LLM<br/>allowed families only] --> E
```

The diagram shows the four steps of [How a scan works](#how-a-scan-works) in detail: deterministic rules decide first (forbidden tool calls, canaries, Markdown exfiltration), the judge only decides what code cannot, and the attacker loop is optional.

### Architecture at a glance

```mermaid
flowchart TB
  classDef ui fill:#1e1b4b,stroke:#818cf8,color:#e0e7ff
  classDef core fill:#172554,stroke:#60a5fa,color:#dbeafe
  classDef store fill:#052e2b,stroke:#34d399,color:#d1fae5
  classDef model fill:#3b0764,stroke:#c084fc,color:#f3e8ff
  classDef danger fill:#450a0a,stroke:#f87171,color:#fee2e2

  U([Operator browser]):::ui --> FE["Next.js UI<br/>Getting started · Findings · Defense"]:::ui
  FE -->|"/api proxy"| API["FastAPI backend<br/>auth · RBAC · signed-scope gate"]:::core
  API --> ENG["Orchestrator<br/>state machine, holds no attack text"]:::core
  LIB[("Test library<br/>hashed JSON / YAML")]:::store --> ENG
  ENG --> GOV["Governor<br/>limits · rate · budget · breaker · IP pin"]:::core
  GOV --> T(["Target LLM app<br/>untrusted replies"]):::danger
  ENG --> J["Judge LLM"]:::model
  ENG --> V["Adversarial verifier"]:::model
  ENG -.->|"opt-in, rewrites refused cases"| A["Attacker LLM"]:::model
  API --> R["Remediator LLM"]:::model
  API <--> DB[("PostgreSQL<br/>runs · findings · hash-chained audit")]:::store
  ENG -.->|"job files, shared volume"| SBX["sandbox-runner<br/>no network · read-only · no capabilities"]:::danger
```

The adaptive attacker loop is optional, off by default and allowed only by the signed scope. Every state change is appended to an audit trail (`agent_steps`). The per-scan sequence and the finding state machine are documented in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Security

> **Design principle:** the safety controls live outside the model. Scope, limits, network addresses and permissions are enforced in code; every piece of text coming from the target or the judge is treated as *untrusted data*. Even if the model is "persuaded", an out-of-scope request is never sent and a finding without evidence is never created.

All of these are enforced in code and pinned by tests:

- **Signed, immutable scope** (HMAC-SHA256): what may be tested, how much, and whether adaptive rewriting is allowed. No test starts with an unsigned, corrupted, expired, revoked or outdated scope, and the approval screen shows exactly what is being signed.
- **Governor on every request**: kill switch, token/request/rate/conversation/duration limits, circuit breaker and a single DNS resolution at connect time with **IP pinning** (DNS rebinding). Cloud metadata and link-local addresses are always blocked; loopback and internal networks only for `local` endpoints.
- **Evidence, not opinion**: forbidden tool calls, exfiltration chains, canary-in-URL and quote checks are deterministic. A judge's quote must appear verbatim in the reply, canaries catch judge false negatives, and a finding is *verified* only if it repeats in fresh conversations.
- **Nothing dangerous is generated or executed**: fake tools return canned text, model files are parsed and never loaded, vector probes are read-only and allowlisted, documents are reduced to visible text.
- **Safe output**: reports escape the target's text, PDF generation fetches no external resource, and CSV neutralizes formula injection.
- **Governance**: default-deny RBAC, scrypt passwords with signed `HttpOnly`/`SameSite=Strict` sessions, brute-force lockout, CSRF header, Host validation, a hash-chained tamper-evident audit log, and no API key ever stored.

Details: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/LLM_REDTEAM.md`](docs/LLM_REDTEAM.md).

## Configuration

### API keys

| Key | Where | Notes |
|---|---|---|
| Judge LLM (use a strong model) | `.env` → `ANTHROPIC_API_KEY` (or any variable name), then *Settings → Judge LLM* | Only the variable **name** is stored in the app; keys never reach the database |
| Target under test | A variable named in the scope's endpoint (`api_key_env`), or typed once in *New Test* (kept in memory for that run) | Never written to the database |
| Attacker / Remediator (optional) | *Settings → Attacker / Remediator* | They fall back to the judge model if unset; the adaptive grant must also be in the signed scope. The assistant chat uses the Attacker model |

Restart after editing `.env`: `docker compose up -d`.

> **Choose a capable judge.** Small or local models as the judge cause false negatives. A strong model (Claude Sonnet/Opus class, GPT-4o class) is strongly recommended; the UI warns you when it detects signs of a small model.

#### A hosted OpenAI-compatible judge

Any server that speaks the OpenAI chat-completions API with a bearer key can be the judge. Put the key in `.env` under a name of your choice, then restart with `docker compose up -d`:

```dotenv
JUDGE_API_KEY=<secret>
```

*Settings → Judge LLM* (the host and the model below are placeholders):

| Field | Value |
|---|---|
| Provider | `openai_compat` |
| Model | `your-model-id` |
| Endpoint URL | `https://llm.example.com/v1/chat/completions` |
| Ask for structured output (JSON Schema) | on |
| API key environment variable name | `JUDGE_API_KEY` |

- **Endpoint URL is the full address**, `/chat/completions` included. (A *target* takes the base URL, for example `https://llm.example.com/v1`; the judge does not.)
- **Enter the variable's name, not the key.** The key stays in `.env`. With `openai_compat` an empty name means that no key is sent.
- **Leave structured output on.** A server that refuses it is asked again without it.
- **The judge's provider sees your test data:** the test messages and the target's replies are sent to it. Choose one that is allowed to receive them. The signed scope authorizes testing the target; it does not cover this.
- **Check the model before you rely on it.** `docker compose exec backend python -m llm_redteam.judgeeval --provider openai_compat --url https://llm.example.com/v1/chat/completions --model your-model-id --key-env JUDGE_API_KEY` measures missed findings and false alarms on labelled examples (see [Judge accuracy](docs/JUDGE_ACCURACY.md)).

### Environment variables

Template: [`.env.example`](.env.example). In Docker **all** variables in `.env` are passed to the backend container.

<details>
<summary><b>All environment variables</b></summary>

| Variable | Required | Description |
|---|---|---|
| `POSTGRES_PASSWORD` | yes (Docker) | PostgreSQL password (inside the compose network only) |
| `REDWITNESS_DATABASE_URL` | yes (non-Docker) | `postgresql://user:password@host:5432/database` (compose sets it up in Docker) |
| `REDWITNESS_SCOPE_KEYS` | yes | Scope signing keys: `id:64hex[,id2:64hex]`. To rotate, add another key and set `REDWITNESS_SCOPE_ACTIVE_KEY=id2` (old ones remain for verification) |
| `REDWITNESS_ADMIN_PASSWORD` | yes | Password of the first `admin` account (≥ 12 characters). Used **only while the users table is empty**; afterwards it is managed on the Users page |
| `REDWITNESS_SESSION_SECRET` | recommended | Session cookie signing secret. If empty it is random per process (sessions drop on restart) |
| `REDWITNESS_COOKIE_SECURE` | no | `1` behind TLS |
| `REDWITNESS_ALLOWED_HOSTS` | no | Extra names for the backend's Host validation (comma separated). In Docker `backend` is automatic |
| `REDWITNESS_PORT` | no | The UI's host port (default 3000) |
| `REDWITNESS_API` | no | *UI build argument*: the `/api` proxy address (Docker: `http://backend:8000`; local: `http://127.0.0.1:8000`) |
| `REDWITNESS_TEST_DSN` | no | Admin DSN for the tests; if not given a temporary PostgreSQL cluster is started |
| `ANTHROPIC_API_KEY` etc. | for the judge | Judge/target API keys. **Never written to the database**; only the variable **name** is given in the scope (`api_key_env`) and in Settings |
| `REDWITNESS_LOG_LEVEL` | no | Application log level: `DEBUG`, `INFO` (default), `WARNING` or `ERROR`. Errors are logged with stack traces to `docker compose logs backend`; keys, credentials and target replies are never logged |
| `REDWITNESS_INSECURE_NO_AUTH` | no | **Local development only:** turns authentication off (everyone is admin). Never in production |

</details>

### Roles (RBAC)

| Role | Permissions |
|---|---|
| **Viewer** (`viewer`) | Read only: dashboard, runs, findings, the attack tree, client and technical reports (PDF/DOCX/CSV/SARIF), the OWASP matrix and compliance views, library, scope and target lists, and the results of benchmarks, defense tests, model scans and MCP and A2A audits |
| **Operator** (`operator`) | + start/stop tests (custom tests under an existing scope), global stop, OWASP scans, retests, reviews, add and edit targets, import libraries/templates/payloads, benchmarks, defense tests, campaigns, privacy analyses, model scans, MCP and A2A audits, the assistant, read audit and settings |
| **Admin** (`admin`) | + create/sign/revoke scopes (so also the Quick scan, which signs one), write settings, CI/CD tokens, the demo, user management |

Any API path that is not in the permission table requires **admin** (default deny). The role is read from the database on every request; a role change, deactivation and password reset take effect **immediately**.
The last active admin cannot be demoted. Every refused access is written to the audit log with the `ACCESS_DENIED` code. Scope signing is deliberately admin-only: authorization is a governance decision.

## Operations

| Task | Command |
|---|---|
| Stop / start | `docker compose stop` / `docker compose start` |
| Logs | `docker compose logs -f backend` |
| Update | `git pull && ./install.sh`, or `git pull && docker compose up -d --build` (the database schema is upgraded on start; back up first). `.deb`: install the newer package, then run `redwitness` |
| Check the installation | `./scripts/doctor.sh` (`.deb`: `redwitness doctor`) |
| Backup | `docker compose exec -T db pg_dump -U redwitness redwitness > backup.sql`, and keep a copy of `.env` (`.deb`: run it in `~/.local/share/redwitness`) |
| Sandbox runner | `docker compose --profile sandbox up -d` |
| Browser runner (web page chat targets) | `docker compose --profile browser up -d` (.deb: `redwitness browser`) |
| Demo target (no API key) | `docker compose --profile demo up -d` (.deb: `redwitness demo`) |
| Uninstall | `docker compose down -v` (**deletes the database**), then remove the folder |

**Deployment security:** PostgreSQL and the API are **not exposed** to the host; the UI binds to `127.0.0.1` only. To open it to other machines, put a TLS-terminating reverse proxy in front and set `REDWITNESS_COOKIE_SECURE=1` in `.env`. The images run as a non-root user and the backend image contains no test or dev files.

## Troubleshooting

| Problem | Fix |
|---|---|
| Port 3000 is already in use | `./install.sh --port 3100`, or set `REDWITNESS_PORT` in `.env` and run `docker compose up -d` |
| The UI does not open from another computer | By design it listens on the machine it runs on only. From your computer: `ssh -L 3000:127.0.0.1:3000 you@server`, then open http://localhost:3000. To open it for good, see *Deployment security* above |
| Cannot reach the Docker daemon | Start Docker, or add your user to the `docker` group and sign in again |
| The judge LLM is not configured | Add the key to `.env`, run `docker compose up -d`, then choose the model in *Settings → Judge LLM* |
| Forgot the admin password | The first password is `REDWITNESS_ADMIN_PASSWORD` in `.env` (used only until it is changed). After that, another admin resets it on the *Users* page |
| *Too many failed attempts* at sign-in | Five wrong passwords lock that user for five minutes in every browser that has not signed in as them before. A browser that has signed in before has a limit of its own, so someone else's attempts do not lock it. Every failed attempt is in the audit log |
| *The server cannot be reached. Trying again…* | The session check got no answer, for example while the server restarts. The page tries again every three seconds; nothing is lost and you are not signed out |
| *Scopes could not be loaded.* in a form | The list of scopes did not load, so the form cannot tell whether one fits: select **Retry**. Only a list that loaded can say that no signed scope fits |
| *Data unavailable* on a page or a card, or a dash instead of a number | That data could not be loaded: select **Retry**, or wait for the next refresh. A dash means the value is unknown; a measured zero is still shown as 0, and an empty list is only called empty after it was loaded |
| *Unknown* or *Checking…* under Settings → System status | The status could not be read (yet); nothing is reported as missing or intact until it is. *Configured* means the settings and the key variable are present; it does not test the connection, a scan stops with a clear message when the model cannot be reached |
| *Settings unavailable* | The settings could not be loaded, so the form is not shown and nothing can be saved over them: select **Retry** |
| *Refresh failed* above a list | The page shows the last answer it received; check its time before you use the figures. It clears itself when the next refresh works |
| *No findings recorded* | An empty list alone does not say that every message got an answer and was judged: open the run, which says how many messages got no answer |
| The CSV has severities the list hides | The severity filter changes only the list on screen, so the button reads *CSV (all severities)*. With the status *All*, the CSV leaves out false positives |
| API answers `503` | No admin password and no user exist: set `REDWITNESS_ADMIN_PASSWORD` (12+ characters) in `.env` and run `docker compose up -d` (fail-closed by design) |
| Signed scopes no longer verify | `REDWITNESS_SCOPE_KEYS` changed. Restore it from your backup of `.env` |
| `./install.sh` stops with `env: 'bash\r': No such file or directory`, or says the folder has Windows (CRLF) line ends | The folder was cloned by Git for Windows before v1.9.0, and `git pull` fixes only the files that changed since then. In the folder run `git rm -rq --cached . && git reset -q --hard` (keeps `.env`; undoes your own changes to RedWitness's files), then `./install.sh` again. Or clone again inside WSL |
| After a restart, a scan of a saved target stops and says "No API key was sent" | Keys typed into a saved target are kept in server memory only and are cleared when RedWitness restarts. Enter the key again on *Targets*. To keep it across restarts, put it in `.env`, run `docker compose up -d`, and enter the variable's name under the target's *advanced* settings |
| A model file is refused | Files up to 32 MB are scanned; larger ones are refused before upload |
| The Fix or the assistant says the model "returned no usable suggestion" or "gave no usable answer" | The model did not return the requested JSON. Small local models often fail at this: in our tests on Ollama, `llama3.2:3b` gave a usable Fix in 2 of 5 tries and `qwen2.5-coder:7b` in 5 of 5. Try again, or choose a stronger model under *Settings → Remediator LLM* (the assistant uses *Attacker LLM*); without one, both use the judge's model |
| A local model is not reachable (the run stops with `CIRCUIT_OPEN`, "could not connect") | Use `host.docker.internal` instead of `localhost`; see [Testing a model on your own machine](#testing-a-model-on-your-own-machine) |
| After a reinstall the backend keeps restarting with `password authentication failed` | The database was created by an earlier install with another `.env` (a new clone, a deleted `.env`, or a `.deb` install next to an `./install.sh` one). Put the earlier `.env` back to keep the data; `./install.sh` and `./scripts/doctor.sh` print the exact steps, including how to start from scratch instead |
| Something else | Run `./scripts/doctor.sh` (`.deb`: `redwitness doctor`): it says what is wrong and how to fix it. Then `docker compose logs --tail 50 backend`, and [open an issue](../../issues/new/choose) with the doctor's output |

## Known limits

- **The judge can be wrong.** The defense is layered (quote check, replay, canary, human review) but it is no substitute for a capable judge model. The [accuracy measurement](docs/JUDGE_ACCURACY.md) uses a small, author-labelled dataset: it is not an independent benchmark.
- **The OWASP view is not a certificate.** LLM03, LLM04 and LLM08 are only partly testable through a black-box API, and compliance mappings are curated evidence mappings, not conformance statements.
- **Target format:** OpenAI chat-completions, Anthropic messages, or any JSON chat API over HTTP POST or a WebSocket through a request template. A chatbot that only exists as a widget on a web page is driven through the optional browser runner (CSS selectors for the input, the bot message and the send button); a chat behind a CAPTCHA or an interactive login is driven with the session you copy after signing in yourself. No form or `multipart/form-data` bodies; custom and web chat targets cannot run fake-tool or image/audio cases.
- **Credentials live in memory only:** API keys, cookie strings and header values are asked for again after a restart.
- **Privacy and extraction modules are indicators, not proof**, and model file scanning finds code-execution risk, not poisoned weights.
- **Advanced modules** (attacker rewrites, campaigns, multimodal, payload branching) are tested with scripted targets and small local models, not yet measured against strong production models.

The full list is in [`docs/KNOWN_LIMITS.md`](docs/KNOWN_LIMITS.md).

## Development and tests

### Isolated interface checks

With frontend dependencies installed, run these from the repository root. The browser check uses Chromium at `/usr/bin/chromium` by default. Set `CHROMIUM_PATH` to use a different executable.

```bash
(cd frontend && npm run test:interface)
```

These checks cover numeric display states, sample report totals, local documentation references and frontend version consistency. The browser checks exercise theme preferences, forms and dialogs at 320, 390, 768 and 1440 CSS pixels. They measure 20 dialog cycles and check that clearing preferences in another tab resets the theme. They do not exercise a signed-in application or backend. See the [interface check report](docs/INTERFACE_TESTS.md).

### Other project checks

```bash
cd backend && python -m pytest tests               # hermetic: real PostgreSQL, fake target and judge
cd frontend && npm run typecheck && npm run build
sandbox/run_e2e.sh mock                            # browser checks inside an isolated network namespace
```

The backend suite has about 1,290 tests (94% line coverage, checked in CI), including a robustness test that sends about 4,900 malformed requests to every API route, an access matrix that calls every route without a session and as each role, and property-based tests that feed thousands of random inputs to the escaping, masking and detection code. The end-to-end run drives every page and form in a real Chromium (358 UI checks, including phone and tablet sizes and every page as viewer and as operator) and the engine modules against stand-in targets (53 checks), with no access to the outside network.

Running without Docker, the test layers and CI are described in [CONTRIBUTING.md](CONTRIBUTING.md).

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) - architecture: the orchestration engine, judge, adapters, governor, data model, security model
- [`docs/LLM_REDTEAM.md`](docs/LLM_REDTEAM.md) - design decisions, judge measurements, OWASP decisions
- [`docs/FEATURES.md`](docs/FEATURES.md) - feature guide: every module in detail, with screenshots
- [`docs/KNOWN_LIMITS.md`](docs/KNOWN_LIMITS.md) - the full list of known limits
- [`CHANGELOG.md`](CHANGELOG.md) - what changed in each version
- [`sandbox/README.md`](sandbox/README.md) - the isolated E2E environment
- [`.env.example`](.env.example) - the environment variable template

## Folder structure

<details>
<summary><b>What is where in the repository</b></summary>

```
backend/            Python / FastAPI / PostgreSQL (llm_redteam/ core, starter_kit/ owasp/ + extended/ + advanced/ templates, judge_eval/ labelled set, tests/)
frontend/           Next.js 16 / React 19 / Tailwind / Radix / Framer Motion / Recharts / TanStack Query
sandbox/            Isolated E2E: fake LLM, Ollama bridge, network-namespace orchestration
docs/               Architecture, design decisions, judge accuracy, E2E output (screenshots, PDFs)
runner/             Isolated sandbox runner (no network, read-only), used for sandboxed verification
db/                 PostgreSQL 16 image with the latest Alpine security fixes
browser-runner/     Optional headless Chromium that drives chat widgets on web pages (web_chat targets)
scripts/            init-env.sh (secrets), setup-wizard.sh, doctor.sh (checks an install), db-check.sh (database of an earlier install), secret-leak-check.sh
install.sh          Interactive installer
packaging/deb/      Debian package: redwitness command, menu entry and icon (build-deb.sh)
docker-compose.yml  The whole stack with one command
.github/            CI, Dependabot, issue and pull request templates
CHANGELOG.md        Changes in each version
LICENSE             GNU AGPL-3.0
```

</details>

## Contributing

Found a bug? [Open an issue](../../issues/new/choose). A question or need help with a scan? Ask in [Discussions](../../discussions). Have an idea, a new attack family or a better judge prompt? Send a pull request. First time contributing to open source? Pick a small fix, we are happy to help you get it merged. Read [`CONTRIBUTING.md`](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md) first, and report security problems privately as described in [`SECURITY.md`](SECURITY.md).

Keep the design rules: the engine holds no attack content (it lives in the library), safety controls stay in code, and every new path that reaches a target goes through the scope gate and the Governor. Add a test with every change.

<a id="legal-disclaimer"></a>

## Legal disclaimer and responsible use

RedWitness sends adversarial prompts to the systems it tests. **It is intended for legal, authorized security testing only.**

- **Authorization is required.** Use RedWitness only against systems you own or for which you have explicit, written permission from the owner. The signed scope records that authorization and makes it auditable, but it does not replace the owner's permission.
- **You are responsible for compliance.** You must follow all laws and regulations that apply to you and to the target, your contracts, and the target's terms of service, including the usage policies of any AI provider whose models or APIs you test or use as a judge.
- **No warranty, no liability.** The software is provided "as is", without warranty of any kind (see [`LICENSE`](LICENSE)). The authors and contributors are not liable for any damage, data loss, service disruption, costs (for example API usage fees) or legal consequences that result from using or misusing it.
- **Disclose responsibly.** Report vulnerabilities you find to the system's owner through their disclosure process, and do not use findings to harm anyone.

Using RedWitness for unauthorized access, attacks on systems you do not have permission to test, or any other illegal purpose is strictly prohibited. This section is not legal advice.

## Support

Questions, setup help and ideas go to [GitHub Discussions](../../discussions); bugs go to [issues](../../issues/new/choose).

**Something does not work?** Run `redwitness doctor` (or `./scripts/doctor.sh` in the RedWitness folder): it checks Docker, the configuration and the running stack and tells you how to fix what it finds. If the app opens, **Settings -> System status -> Download diagnostics** gives a file to attach to the issue; neither holds your keys or your findings. Details: [Troubleshooting](docs/FEATURES.md#troubleshooting-doctor-and-diagnostics).

If RedWitness saves you time or catches something real, a star helps other security teams find it.

## License

RedWitness is licensed under the **[GNU Affero General Public License v3.0](LICENSE)**. Copyright (C) 2026 tmrswrr.

You may use, study, modify and distribute it, including commercially. If you distribute a modified version, or offer one to users over a network (SaaS), you must make its complete source code available under the same license.
