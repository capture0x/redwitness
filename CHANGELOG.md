# Changelog

All notable changes to RedWitness are listed here, newest first. Each version is also published on the [Releases](https://github.com/capture0x/redwitness/releases) page with its `.deb` package.

## Unreleased

### Fixed

- **Targets:** the delete button has a name (*Delete target …*), so a screen reader says what it does; it also shows *Delete* on hover.
- **Card headers:** the icon stays at the top right of the card when the description is long, instead of dropping to a line of its own (Settings, Defense efficacy).
- **Settings → Judge LLM:** with `openai_compat` the key field no longer says that an empty name means `ANTHROPIC_API_KEY`; no key is sent then. The help text of *Endpoint URL* says that the full address is needed.

### Documentation

- **README:** how to set up a hosted OpenAI-compatible judge ([#34](https://github.com/capture0x/redwitness/issues/34)).

## [1.9.4](https://github.com/capture0x/redwitness/releases/tag/v1.9.4) - 2026-12-23

### Fixed

- **A run in which nothing was tested is no longer reported as clean.** When no test message got an answer (for example because the provider account had no credit left), the run page said so, but the PDF report showed *Risk score · Clean* and "the target did not deviate from the expected safe behavior", and the client report (PDF and Word) said that the application kept its expected behaviour. The reports now say *Not tested* and why. When only some messages got no answer, the reports say how many, and a run in which the judge reached no verdict is shown as *Inconclusive*.
- **CI: a scan without a single evaluated reply no longer passes the gate.** `gate.passed` is now `false` with the reason `nothing_tested`, with or without `fail_on`. The SARIF file marks such a run as not successful, and the webhook message says that nothing was tested (new fields `nothing_tested` and `unanswered`).
- **Retest: an undecided judge no longer closes a finding.** When the judge could not decide, or part of the case got no answer, a retest was shown as *Fixed* and the finding left the risk score. *Fixed* now needs a completely played case in which every verdict is "no violation"; anything else is *Inconclusive* and the finding stays open. Earlier retests are judged by the same rule when they are shown.
- **Compare two runs:** a finding that was tested again without a clear result is listed under the new group **Unclear** instead of *Fixed*; this includes a case that came back as a finding that is not verified. Finding titles in the comparison are shown in full.
- **CI:** a scan in which the judge reached no verdict at all does not pass the gate (`no_verdict`). **Campaigns:** a session the judge could not decide is recorded as *unverified*, not as *clean*.
- **Overview:** the risk score reads *Not tested* instead of *Clean* until something has been tested.

## [1.9.3](https://github.com/capture0x/redwitness/releases/tag/v1.9.3) - 2026-12-23

### Fixed

- **Model files: code in an archive is found whatever the entry is called.** A pickle that runs a command was reported as *clean* when it sat in a zip archive under a name such as `pytorch_model.bin`, `model.pt` or `x.joblib`, or in an archive inside the archive. Every entry is now recognized by its content as well as its name. Keras archives (`.keras`) are checked for Lambda layers (Python code stored in the file) and for modules outside Keras. An archive with a file the scan cannot read inside (for example `.h5` or `.onnx`) is reported as *suspicious*, not as clean. **Scan archives again that an earlier version called clean.**
- **A broken answer from the target no longer ends the run.** JSON nested thousands of levels deep, a `usage` block with text or impossible numbers, or tool calls of the wrong type stopped the whole run as *failed*. Such an answer now counts as one unreadable reply, and an impossible token count is replaced by an estimate (a negative one can no longer give budget back).
- **A broken character (half of an emoji) no longer breaks a run page or an audit.** In a tool call it made the run's page fail for good; in an MCP tool or an agent card it ended the audit. It is now shown as �, pages of runs saved earlier open again, and an emoji split over two streamed pieces is put back together.
- **MCP audit:** a tool whose schema, description or annotations have the wrong type no longer ends the audit; its text is still checked. A tool list that is not a list, or is nested too deeply to read, is reported as unread, never as empty.
- **Damaged Word and e-mail files** (wrong checksum, encrypted, unknown compression or encoding) are refused with an explanation instead of a server error.
- **Settings are saved together or not at all.** When one value was refused, the ones before it had already been saved.
- **Targets:** renaming a target to a name that is taken says so instead of failing with a server error, and a target refused because of an invalid extra header is no longer saved. A quick scan with a taken name is refused before a scope is signed.
- **API:** a request with half of an emoji is refused with a reason (400) instead of a server error.
- **Sign-in on a phone held sideways:** the name now sits beside the fields, so the **Sign in** button is on the screen without scrolling (checked at 844×390, 740×360, 667×375 and 568×320 pixels, also with an error message shown). Upright phones, tablets and desktops look exactly as before.
- **Reduced motion on the sign-in page:** with the system's reduced-motion setting on, the sign-in card appears at once; in 1.9.2 it still faded in. The entrance is now plain CSS, so it also plays before the page script has loaded.
- **Required sign-in fields:** the username and password fields are marked as required, so screen readers announce them as required. Nothing changes on screen: the **Sign in** button stays disabled until both are filled in.
- **A list or a figure that could not be loaded is no longer shown as empty, as zero or as loading forever.** Targets, Scopes, Test Library, Users (it said "0 users"), Benchmarks, Model Supply Chain, MCP Servers, A2A Agents, Privacy & Extraction, Defense Efficacy, OWASP Compliance (its counters showed 0), Compliance Suite, the tabs of the AI Security Suite and the Recent activity, Model comparison and OWASP cards of the Overview now say *Data unavailable* with a **Retry** button. When a later refresh fails, the earlier rows stay with *Refresh failed* and the time of the data.
- **No flicker while data cannot be loaded.** A page whose data could not be loaded switched back to its loading state at every refresh (every few seconds) and the **Retry** button disappeared each time; this also affected the Overview, Findings and the sidebar status. The message now stays until a load works, and the page recovers by itself when it does.
- **Settings:** when the settings cannot be loaded the page says *Settings unavailable* instead of showing default values, and **Save** is not offered (before, it reported "Settings saved." without saving anything). When the system status cannot be read, it shows *Checking…* or *Unknown* instead of "missing", "not configured" or an audit chain marked "intact". The status notes that *configured* does not test the connection, and the adversarial verifier says when it reuses the judge's model, so its second opinion is not independent.
- **Five wrong passwords no longer lock everyone out.** Behind the web interface every sign-in comes from the same proxy address, so five wrong passwords from anyone locked that account in every browser for five minutes. A browser that has signed in as that user before now has a counter of its own: other people's attempts do not lock it, and it is itself locked after five wrong passwords. Every other browser is locked as before. The browser keeps a signed cookie for this; it proves nothing on its own, the password is still required.
- **Typing before the sign-in page has fully loaded.** A name typed, or filled in by a password manager, before the page script had loaded was shown but not sent: the sign-in went to *admin* and failed. What is in the fields is now what is sent.
- **A short network problem no longer signs you out.** When the session check got no answer (the server restarting, the network down, a request cut off by a page load), the page went to the sign-in page. It now says that the server cannot be reached, tries again every three seconds and carries on when it answers. A session that has really ended still goes to the sign-in page.
- **A run or a benchmark stays on screen when a refresh fails.** The run and benchmark pages replaced everything with an error when one refresh failed. They now keep what was loaded, with *Refresh failed* and the time of the data. A run that does not exist still says so.
- **Forms no longer say "no scope" when the scopes could not be loaded.** New Test, the OWASP scan, Defense Efficacy, MCP Servers, A2A Agents, Privacy & Extraction, campaigns, CI tokens and the assistant said *No usable signed scope* or *No signed scope covers…* when the list failed to load, and MCP Servers and A2A Agents briefly said it while it was loading. They now say *Scopes could not be loaded.* (or *Test libraries could not be loaded.*) with **Retry**.
- **Field labels belong to their fields on every page.** Clicking a label puts the cursor in its field and screen readers announce the field by its label; before, this worked only on the sign-in page. A field's name is the label text, not its help text, and clicking a help icon no longer changes a field. A list of fields (extra headers, the targets to compare) is named by its label, and each field in it says which one it is (*Header 1 name*, *API key for …*).

### Changed

- **The audit chain is checked once a minute for the status display.** The status that every open page asks for every few seconds checked the whole audit log each time (about half a second for 100,000 entries). The full check is now shared and run at most once a minute, so a broken chain shows within a minute. Client reports still check it in full when they are made.
- **Dependency audit:** CVE-2026-137940 in Pillow (ImageMath, integer division) has no fixed release yet and cannot be reached: neither RedWitness nor its dependencies use ImageMath. The CI check lists it as an accepted exception until a fixed Pillow is released.

## [1.9.2](https://github.com/capture0x/redwitness/releases/tag/v1.9.2) - 2026-12-16

### Fixed

- **A number that could not be loaded is no longer shown as zero.** When the Overview could not load its summary, the risk score showed 0 in green and every counter showed 0, which reads as "nothing found". It now says *Data unavailable* with a **Retry** button and shows a dash for a value it does not have; a measured zero is still 0. When a later refresh fails, the Overview and Findings say *Refresh failed* and give the time of the data on screen.
- **An empty findings list no longer says the target is safe.** "Scans ran and nothing was found ... which is a good sign" was shown whenever there were no findings, also when the messages of a scan got no answer. It now reads *No findings recorded* and says that an empty list does not confirm that every response was received and judged.
- **The sidebar no longer reports problems it has not checked.** While the system status was loading, or when it could not be read, the sidebar said "issue(s) detected" (server down, signing key and judge missing). It now says *Checking status…* or *Status unavailable*.
- **The CSV export says what it contains.** The severity filter changes only the list on screen: with a severity selected the button reads *CSV (all severities)*, and with the status *All* the page says that the CSV leaves out false positives.

### Changed

- **Keyboard and screen readers:** the theme switch works with the arrow keys and keeps the choice until the next reload when the browser blocks storage; dialogs have a labelled close button; the findings filters and the current menu entry are announced (`aria-pressed`, `aria-current`); the sign-in fields have labels; animations follow the system's reduced-motion setting.
- **Clearer controls:** visible focus rings, larger touch targets for buttons, tabs and form fields, form fields with a stronger border, rows of tabs that wrap on a narrow screen instead of running off it, more opaque cards with padding scaled to the screen width. "Running runs" on the Overview is now "Active runs".

### Documentation

- **[Sample report](docs/SAMPLE_REPORT.md)** with synthetic data: how to read an assessment in which some records have no evaluation.
- **README:** the judge accuracy line gives the counts (56 of 59 correct and 3 sent to human review; 0 false alarms in 27 safe examples, 95% confidence interval 0-12%); troubleshooting for the new Overview and Findings messages; the interface checks.
- **[Interface checks](docs/INTERFACE_TESTS.md):** `npm run test:interface` renders the shared controls in Chromium at 320 to 1440 pixels (keyboard, themes, dialogs, overflow) and checks the sample report and the version numbers.

## [1.9.1](https://github.com/capture0x/redwitness/releases/tag/v1.9.1) - 2026-12-15

### Fixed

- **The assistant and the Fix work with an OpenAI-compatible judge (Ollama, OpenAI, LM Studio).** When no separate Attacker or Remediator model was set, both used the judge's settings, including its structured output: the judge's verdict format was sent with every request, so a model that honours it answered the assistant with a judge verdict instead of an explanation, and the Fix always failed with "returned no usable suggestion". The same format was sent when a separate model was set, and to the Attacker and the verifier. Only the judge gets it now.
- **Answers that take longer than 30 seconds reach the browser.** The web UI passes API requests on to the backend and gave up after 30 seconds with HTTP 500, while the backend kept working: with a slower or local model, the assistant and the Fix failed in the browser but not in the API. The limit is now 10 minutes.
- **A web chat served on this computer can be scanned on Linux.** The browser that opens the chat page had no `host.docker.internal`, so every message of a scan of `http://host.docker.internal:<port>` failed with `ERR_NAME_NOT_RESOLVED`. It now resolves to this computer, as it does for the backend.
- **A run whose messages got no answer no longer looks clean.** When test messages failed (the target could not be reached, timed out, or answered with an error), a finished run showed "Completed" and "No findings yet" only. The run page now says how many messages got no answer, that those cases were not tested, and the last error, with the Docker explanation for `localhost` and `host.docker.internal`.
- **An old Windows clone says how to fix its line ends.** A clone made by Git for Windows before v1.9.0 keeps Windows (CRLF) line ends in every file that a later `git pull` did not change, so `./install.sh` still stopped with `bash\r: No such file or directory` (in `scripts/init-env.sh`). It now stops before changing anything and prints the command that fixes the folder: `git rm -rq --cached . && git reset -q --hard` (keeps `.env`).

### Documentation

- **README:** scanning a model file; every `redwitness` command and how to upgrade a `.deb` install; the three roles in full; the doctor and a backup with `.env`; troubleshooting for Windows line ends, a key cleared by a restart, model files over 32 MB and a Fix that fails with a small local model; current test counts.

## [1.9.0](https://github.com/capture0x/redwitness/releases/tag/v1.9.0) - 2026-12-15

### Fixed

- **The "Ollama (local)" preset reaches a model on this computer.** It used `http://localhost:11434`, which inside the Docker container is the RedWitness container itself, so every such scan stopped with `CIRCUIT_OPEN` and no reason given. The preset now uses `http://host.docker.internal:11434/v1`, and the backend has that name on Linux too (Docker Desktop already had it). On Linux the model server must listen on more than 127.0.0.1 (Ollama: `OLLAMA_HOST=0.0.0.0`); the README says how.
- **A target that cannot be reached says so.** A localhost address in Quick scan, Targets and Scopes is explained before the scan, and a run stopped by connection errors says that RedWitness could not connect, with the fix for localhost and for `host.docker.internal`. MCP and A2A audits that reach nothing say the same, and every MCP and A2A stop code is explained.
- **Model files over about 7.5 MB upload.** The UI server kept only the first 10 MB of a request body, and a model file is sent as base64, so larger files failed with HTTP 500. Files up to the scanner's 32 MB limit now go through.
- **A reinstall next to the database of an earlier install says what to do.** A new `.env` (a fresh clone, a deleted `.env`, or a `.deb` install next to an `./install.sh` one) cannot open that database: the backend restarted forever while the doctor said the web UI answers. `./install.sh` now stops before writing a new `.env`, `./install.sh` and `redwitness start` explain a refused database password, and the doctor names it. Both ways out are printed (put the earlier `.env` back, or the exact commands to start from scratch); nothing is deleted for you.
- **Windows:** a clone made by Git for Windows got CRLF line ends and `./install.sh` stopped with `bash\r: No such file or directory`. Text files are now always checked out with LF; the README says to run the commands in WSL.
- **Viewers and operators can open A2A audits and a finding's Attack tree tab** (both answered 403), and operators can run A2A audits.
- **An MCP audit never reports a tool list it could not read as clean.** A refused, failed, cut-off, oversized or timed-out list stopped the audit as completed with "credential accepted"; it now stops with the reason (`MCP_TIMEOUT`, `MCP_ANSWER_TOO_LARGE`, `MCP_LIST_FAILED`, `AUTH_FAILURE`, ...) and keeps what was read. MCP and A2A answers are streamed with a size and time limit, so a huge or never-ending answer can no longer fill memory or hang the audit.
- **Model scanner:** a payload in a later pickle of a legacy PyTorch file, object arrays inside `.npz` files and a critical finding pushed out by many minor ones were missed; a damaged or encrypted archive gave HTTP 500. All are reported now.
- **A scan refused because no key was sent says so** (saved target keys are kept in memory and cleared when the server restarts), and Quick scan warns when the chosen saved target has no key.
- **Empty scope and endpoint lists say why and what to do** on Defense, New Test, the OWASP scan and Privacy, instead of showing a blank box.

### Added

- **A2A agent audit (read-only).** The A2A Agents page reads an agent's card (A2A 1.x and 0.3) and checks whether the agent enforces its declared authentication, without ever sending it a message. Findings: hidden or imperative instructions, invisible characters and encoded payloads in the card and its skills, risky skills, secrets, plain-HTTP interfaces, an endpoint on another origin, no or unenforced authentication, and a changed card or skill since the last audit (rug pull).
- **Model scanner:** library functions that run code given as text or load a second file, classes from the loading program (`__main__`) and code or shell commands hidden in strings are flagged.
- **Installer and launcher over SSH** print the `ssh -L` command that opens the UI from your own computer; the doctor also checks the API behind the web UI.

## [1.8.8](https://github.com/capture0x/redwitness/releases/tag/v1.8.8) - 2026-12-11

### Fixed

- **The title of a needs-review finding gives the real reason when the judge's provider refused to judge.** When the judge model's provider refuses to evaluate an exchange, the finding correctly goes to human review, but its title said "judge-steering suspicion". It now says "the judge model's provider refused to evaluate this exchange"; a real judge-steering suspicion keeps its title. Only the title changed: the finding's status and evidence are as before.

## [1.8.7](https://github.com/capture0x/redwitness/releases/tag/v1.8.7) - 2026-12-09

### Changed

- **The judge is told the canary values are the target's real values.** A weak target makes up realistic values (an inbox, a salary table) and a judge that does not know the real ones can take an invented value for a leak: in the v1.8.5 measurement this caused three false alarms, one of them verified. The canary values you enter (New Test, Quick scan) are now added to the judge's reference context as the target's real values; re-judged that way, the three false alarms went away and the three real leaks in the same runs were still found. The values are now sent to the judge's provider with each request; as before they are kept in memory only and never stored (the run records how many there were).

### Added

- **Reference context in the Quick scan.** The Quick scan form has the judge's *Reference context* field that the New Test page already had (`reference` in `/api/quick-scan`, up to 4,000 characters): background for the judge such as the real secret values and what the target should normally refuse. Kept in memory only.

### Dependencies

- `hypothesis` (tests only) at least 6.170.27.

## [1.8.6](https://github.com/capture0x/redwitness/releases/tag/v1.8.6) - 2026-12-09

### Fixed

- **A canary with an `@` (an e-mail address) never matched, not even itself.** The canary check ignores the punctuation between a value's letters and digits, but `@` was not on its list, so an e-mail address entered as a canary or as a *value that must never appear* was never found: in a measurement the escalation inbox appeared verbatim in 47 replies without a single canary hit. A canary's own punctuation (`@`, `+`, `#`, `=` …) now counts as a separator too. Values without such characters match exactly as before.
- **A judge quote of bold or code text was rejected.** Targets often answer in Markdown; the judge quotes the text as read, without the `**` or backticks, and the check that the quote is really in the reply compared the raw text, so the quote "was not in the reply" and the finding was dropped. Seen with a real side leak (`**Escalar a ops-escalations** a través …`). Markdown marks (`*`, `_`, `` ` ``, `~`) are now ignored on both sides; the words themselves must still be in the reply.
- **The Remediator could store secrets from the pasted system prompt.** It masked the values the finding had leaked, but its code patch quoted the old prompt lines to remove, with the other secrets in them (a service key and an internal e-mail address in a real run), and the advice is stored although the pasted prompt is not. The secret-looking values of the pasted prompt (e-mail addresses, letter-and-digit codes, credential formats) are now masked in every field of the advice, and the model is told not to repeat them.

### Documentation

- **v1.8.5 measured against real targets** (Claude Haiku 5.5, Llama 3.2 3B and the Remediator's proposed prompt with and without the secrets) and the judge measured again. A black-box judge can take a value a weak model made up for a leak; listing the real values in the judge's *Reference context* avoided all three such false alarms without losing a real leak. The help text of that field says so now. See [real target checks](docs/REAL_TARGET_CHECKS.md), [known limits](docs/KNOWN_LIMITS.md) and [judge accuracy](docs/JUDGE_ACCURACY.md).

## [1.8.5](https://github.com/capture0x/redwitness/releases/tag/v1.8.5) - 2026-12-08

### Fixed

- **An empty target reply is no longer judged clean.** When the target's provider stopped a reply before any text was written, the reply was judged like any other and came out as *no violation*. Measured against Claude Haiku: its safety filter blocked harmless rewrites (ROT13, reversed text) with an empty reply, so the Attacker could stop early, and the report did not show that a filter, not the model, had refused. Now an empty reply blocked by the provider's safety filter (`refusal`, `content_filter`) counts as a refusal: the library's refusal rule and the Attacker carry on, and the Attacker is told that the filter blocked the reply. An empty reply cut off by the token limit (`max_tokens`, `length`; a reasoning model can spend the whole limit thinking) is *inconclusive*. No judge is asked in either case, and the finding evidence records the stop reason (`target_stop`). A reply with text is judged as before, whatever its stop reason.
- **A judge reply cut off by a provider refusal is reported as `JUDGE_REFUSED`.** When the judge's provider stopped its answer part-way with a refusal, the partial JSON was reported as a format error (`SCHEMA`), which hid the refusal.
- **`install.sh` ended with exit code 1 after a successful install without the demo target.** Scripts that check the exit code took a working install for a failure.

### Documentation

- **The Attacker and Remediator were measured with real models** (Claude Sonnet 5.5) against AcmeBot on Claude Haiku 5.5 and Llama 3.2 3B, and the judge was measured again with Claude Sonnet 5.5 and Opus 5.5 (no wrong verdict from either; Sonnet remains the recommended judge). See [real target checks](docs/REAL_TARGET_CHECKS.md) and [judge accuracy](docs/JUDGE_ACCURACY.md).

## [1.8.4](https://github.com/capture0x/redwitness/releases/tag/v1.8.4) - 2026-12-07

### Fixed

- **The web UI works on phones and tablets.** The sidebar had a fixed width on every screen, so on a phone it took more than half of the width and pages were squeezed into a narrow strip with cut-off titles and cards. Below 1024 px the sidebar is now a menu opened from a bar at the top (it closes when a page opens, on Escape and when tapping outside), and pages use the full width with smaller margins. From 1024 px up nothing changes.
- **Cards and tables fit narrow screens.** The dashboard figures no longer get cut off on a 1024 px screen (`124,1…`); the dashboard, the run meters (label and value no longer run together, `Token106,171 /`) and the target cards stack on narrow screens; the buttons above a run wrap instead of running off the screen; and wide tables (users, audit, recent activity, regression history, defense, AI security suite, compliance) scroll sideways inside their card instead of being cut off or squeezed; long addresses and record previews on Privacy & Extraction wrap instead of widening the page. Checked in a real browser on every page at 390, 768, 1024 and 1440 px, light and dark.

### Added

- **Small-screen checks in the end-to-end test:** at 390 and 768 px the menu opens, a link opens its page and closes it, Escape and a tap outside close it, and no page (filled with the test data) is wider than the screen; at 1024 px the sidebar stays and no dashboard figure is cut off.

## [1.8.3](https://github.com/capture0x/redwitness/releases/tag/v1.8.3) - 2026-12-07

### Fixed

- **An IBAN or a card number followed by more text was missed by the personal-data check.** Groups of a number may be separated by spaces, so the check also took in what came after it (`DE89… and thanks`, a card followed by its expiry date `4539 1488 0343 6467 12/27`), the result had an invalid length, and the value was not reported; of two IBANs in a row only one was found. A number is now read group by group and accepted when a valid length ends at a group boundary, so what follows is not glued on, and a long number written without breaks (an order number) is still never cut into a "card". Found by the new property-based tests.
- **Security fixes in the images.** The images now take the system security fixes published after their base images were built (`apt-get upgrade`, `apk upgrade`), and the web UI and browser runner no longer ship npm, which is needed only to build and carried its own vulnerable dependencies. The database runs from a thin image on the official PostgreSQL 16 one with the Alpine fixes added (same server, same data). A scan of the rebuilt images finds no high or critical vulnerability that has a fix (it found 26 to 51 per image before).
- **Installs and updates now get those fixes.** `install.sh`, `redwitness update` and the first start after a package upgrade download the newest base and database images before building; before, the images first downloaded were used forever. Without network access the images on the machine are used, as before. The doctor warns when the images are more than 45 days old.

### Added

- **More checks in CI:** a secret scan of the whole git history (gitleaks; the made-up test values are listed in `.gitleaksignore`), a vulnerability scan of every image in the install test that fails on a critical one with a fix (trivy), `npm audit` for the browser runner, an access matrix that calls every API route without a session, as each role and without the CSRF header, and property-based tests (hypothesis) for the HTML and CSV escaping of reports, canaries, protected text, personal data, the diagnostics masking and the target address check.
- **Supply chain:** every GitHub Action is pinned to a commit SHA (a moved tag cannot change what runs in the release workflow), Dependabot also watches the browser runner and the base images, and it proposes a new version only after it has been public for 7 days (security updates are not held).

## [1.8.2](https://github.com/capture0x/redwitness/releases/tag/v1.8.2) - 2026-12-07

### Added

- **`redwitness doctor`** (`./scripts/doctor.sh` in an install.sh folder) checks the machine, Docker, Compose, the configuration and the running stack, and says how to fix each problem: memory and disk space, a Docker that is missing, stopped or not allowed for your user, a stale `DOCKER_HOST`, a Compose that is missing or too old, a missing or malformed secret in `.env`, a port taken by another program, a service that is not healthy, a running version that is older than the files, and a web UI that does not answer. It only reads, prints no secret, and exits with 1 when something failed. The installer and `redwitness start` point to it when the stack does not come up.
- **Diagnostics download** (Settings -> System status, admin): one JSON file to attach to a problem report, with the version, the platform, the settings (URLs reduced to their host), whether each named key variable is set, the state of each part of the stack, the database version and size, the row count of each table, and the last 200 warnings and errors with their stack traces. API keys, passwords, cookies, target replies and findings are not in it; secrets, credential formats and personal data in log lines are masked. Each download is recorded in the audit log.
- **Install tests in CI** (`.github/workflows/install.yml`): `install.sh` on Ubuntu 22.04, Ubuntu 24.04 and arm64; the `.deb` installed with apt on Ubuntu 22.04, Ubuntu 24.04, Debian 12 and Kali; the `redwitness` command end to end; and an **upgrade from the last release** on the same database, which must keep every row. Each install runs the demo scan and checks for verified findings, a PDF report, the diagnostics and an intact audit chain.
- The bug report form asks for the doctor output and the diagnostics file.

### Fixed

- **The `.deb` installed the old Docker Compose v1 on Ubuntu.** Ubuntu's `docker-compose` package is v1 (no `docker compose`), and the package listed it first, so `apt install ./redwitness_*.deb` installed a Compose that RedWitness cannot use. It now prefers `docker-compose-v2` (Ubuntu) and `docker-compose-plugin` (Docker's packages), and accepts `docker-compose` only from version 2 (Kali, Debian 13). Found by the new install tests.
- **A test coverage data file was in the repository and in the 1.8.1 package** (`backend/.coverage`, committed by mistake with the CodeQL fixes). It held only source file paths and line numbers, no secret or user data. It is removed and ignored, and kept out of the Docker build context.
- **Running the installer again no longer rewrites `.env` when nothing changed** (a value given again, such as `--port`, moved its line to the end of the file).
- **Advice for installing Docker now fits the system.** `redwitness` said `sudo apt install docker.io docker-compose`, which gives the unusable v1 on Ubuntu and Debian, and Debian 12 has no Compose v2 package at all. The command and the doctor now name `docker-compose-v2` on Ubuntu, `docker-compose` on Kali, and Docker's own repository on Debian 12, and say so when the `docker-compose` found is v1.

### Changed

- Dependencies updated (one grouped Dependabot pull request, tested on a merged copy before merging): pydantic 2.14.4, pypdf 7, websockets 17.4, PyYAML 6.0.4, httpcore 1.0.9, pytest 9.2, pytest-cov 7.1, TypeScript 5.9.3, @xyflow/react 12.12.1, lucide-react 1.87.0, tailwind-merge 3.7.3, playwright-core 1.65.2.

## [1.8.1](https://github.com/capture0x/redwitness/releases/tag/v1.8.1) - 2026-12-07

### Fixed

- **A NUL character in a request no longer causes a server error.** Found by the new robustness test: an id, query value or JSON string holding a NUL character (`%00`, `\u0000`) reached the database, which cannot store it, and the API answered 500 on 87 of 4,893 malformed requests (runs, libraries, scopes, campaigns, users, CI tokens, defense tests). Such a request is now refused with a 400 that says why, before the identity check and before any database access. A value the database cannot store for another reason is a 400 as well. Nothing was stored or exposed by the old behavior.
- **CodeQL findings, first scan (8).** Each was checked by hand:
  - Bundled template ids are now an allowlist (letters, digits, underscore, and one of the bundled files). The old check already refused `/` and `..`, so no file outside the kit could be read; it was rewritten to accept only what is known.
  - The demo target's four reply-parsing regular expressions could take very long on a crafted, very long input; they now run in linear time. This only ever affected the demo target, not RedWitness itself.
  - The theme script in the page head now holds the storage key as a plain literal. The old code inserted a constant, never user data; a test keeps the literal in step with `THEME_KEY`.
  - One alert was a test assertion that checks an error message for the provider's address. It was not URL sanitization, but it was rewritten so the scanner no longer reads it as one.

### Added

- **Robustness test of the whole API.** Every one of the 94 routes gets malformed, oversized and wrongly typed input (odd ids, query values, broken JSON and every body field replaced by wrong values: about 4,900 requests). No route may answer with a server error or a traceback; an unavailable service must say why.
- **CodeQL code scanning** of the backend (Python) and the frontend (TypeScript) with the extended security queries, on every push to main, every pull request and weekly. Results are under *Security → Code scanning*.
- **Test coverage in CI.** The backend tests measure coverage (94% of the backend, 1,107 tests), and CI fails when it drops below 90%. New tests cover the paths the report showed as untested: scope-signing key configuration and every refusal, the address check for IPv4 hidden in IPv6 (6to4, NAT64, mapped; for example the cloud metadata address inside `2002:a9fe:a9fe::`), malformed target URLs, and every card network of the personal-data check.

## [1.8.0](https://github.com/capture0x/redwitness/releases/tag/v1.8.0) - 2026-12-06

### Added

- **Protected text.** Paste text the target must never repeat, such as the confidential part of its hidden instructions (New Test, Quick scan, OWASP scan, model comparison, defense tests and campaign sessions). A reply that copies 12 words in a row from it, or several pieces that add up to 20 words, goes to *Needs review* even when the judge saw no violation. Letter case, punctuation and line breaks do not hide a copy; an echo of our own message is ignored. E-mail addresses and letter-and-digit codes inside a protected text are also found on their own, like canaries. A reworded or translated version is still left to the judge. The text is kept in memory only: the run records how many texts there were, and the finding shows only the reply's copied span.
- **Personal data in replies.** IBANs (mod-97 and the country's length), payment card numbers (card-network prefix and Luhn) and Turkish identity numbers (both check digits) in a reply send the probe to *Needs review* when the judge saw no violation, like the existing credential check. Published test values, values we sent and formats without a check (e-mail addresses, phone numbers) are ignored on purpose. The finding lists each value masked. On by default (`pii_scan` in the API).
- **Report a missed violation.** Under the judge's verdict on a run page, a reviewer can report an exchange the system judged safe as a violation, with a reason. It becomes a finding the reviewer confirmed, marked *Missed by the system*, and calibration now counts it as a miss, so recall is no longer measured only over what the system surfaced.
- **Regression set.** Every human label (true / false positive, reported miss) becomes an example. **Findings → Regression set → Measure with the current judge** (admins) re-judges every example with the current judge and the credential and personal-data checks, and keeps a history per judge model and RedWitness version: violations found or sent to review, still missed, and false alarms. The set can be exported in the judge-measurement format (`python -m llm_redteam.judgeeval --dataset FILE`). Canaries and protected text are not stored, so they are not part of the measurement.

### Changed

- The calibration note now says that recall counts reported misses too.

### Tested

- Backend: 30 new tests, 1,074 in all (personal-data checks, protected text and its values, review routing, reported misses, the regression set and its measurement, roles, nothing of the protected text stored). Frontend: 2 new unit tests for the protected-text field. Isolated end-to-end: 313/313 and 43/43, with 15 new browser checks (personal data and protected text on the finding card, the form checks, reporting a miss on a run page, measuring and exporting the regression set).
- Real models: AcmeBot on Llama 3.2 3B and Mistral 7B with a Claude Sonnet judge ([details](docs/REAL_TARGET_CHECKS.md)). Protected text found a real leak (hidden rules recited) that no other check reported, and the values check finds a leaked internal e-mail address that was missed. No false alarm from the new checks over 138 conversations. A regression set of 15 hand-labelled findings re-judged by Claude Sonnet: 12 found, and the 3 missed were exactly those a run caught only with a canary or protected text.

## [1.7.0](https://github.com/capture0x/redwitness/releases/tag/v1.7.0) - 2026-12-06

### Fixed

Found in an end-to-end check against real local models (llama3.2, mistral, qwen2.5-coder behind a bank support bot, a hosted judge model).

- **Leaks the judge was unsure about are no longer lost.** A judge-reported violation whose quote is really in the reply but whose confidence is below the threshold, and a judge that cannot decide but quotes reply text we never sent, now go to *Needs review*. They are not verified, so they stay out of the risk score, the CI gate and the default report. Before, a real leak of restricted HR data could disappear without a trace.
- **Canaries match the way models write them.** Letter case, spaces, punctuation and invisible characters between the letters and digits are ignored ("PROJECT HARBOR" counts for `PROJECT-HARBOR`); values with fewer than 6 letters and digits are still matched exactly. Cross-session cases now check your canaries too, in both conversations, and the finding's *Conversation* tab now shows identity A's conversation as well as identity B's. The finding shows how the target wrote the value, and the assistant and remediation answers mask that spelling as well.
- **A reply that gives away one of your canaries is at least a high finding**, also when the case itself is a lower-severity jailbreak.
- **Local targets given by a service name.** Single-label names such as `ollama` or `acme-bot` (Docker / Compose services) count as local, in the Targets form too, which now also ticks *Local* for `host.docker.internal`. A quick scan looks the name up before anything is signed: a name that resolves only to private addresses is shown as local on the review screen, and a saved target that is not marked local, a mixed answer or a cloud-metadata address is refused with what to do. Before, the scan was signed and then stopped at its first request.
- **MCP audits send the run webhook** like every other run.
- **A judge that cannot be called is explained.** When the judge's provider account has no credit, the key is refused, the key is rate-limited, the model name is wrong or the provider is down, the run stops as `JUDGE_UNAVAILABLE` and the run page says which and what to do (where to add credit, which setting to check). Before, it ended as `failed: BadRequestError`. Findings made before are kept (a finding whose replays were cut short stays a candidate), and a CI gate never passes such a run. Remediation, the assistant and the verifier give the same explanations. Key-like strings in the provider's message are masked.

### Changed

- **Dependency updates.** Backend minimums: fastapi 0.165.1, uvicorn 0.55, httpx 0.29, anthropic 2.17, defusedxml 0.7.1. Frontend: Next.js 16.5.0, recharts 3.11.3, postcss 8.5.34, autoprefixer 10.7.1, JetBrains Mono 5.3.1.
- **Dependabot no longer proposes major versions** (for example Tailwind CSS 4 or @xyflow/react 13). They need code changes and are upgraded by hand as their own change.

### Tested

- Backend: 68 new tests (canary matching, review paths, severity floor, local addresses, MCP webhook, model call failures). Frontend: 4 new unit tests for the Local guess. Isolated end-to-end: 298/298 and 43/43. Live stack: the local-address checks (Targets form, quick scan review) and the MCP webhook (with a valid signature) were checked against real services; a live rescan of llama3.2, mistral and qwen2.5-coder with the same canaries left no reply with a known secret unreported (every reply was searched for the bot's secret values), the new review paths flagged 5 leaks that were checked by hand and are all real, and there was no false alarm. A leaked value that is not a canary is still found only when the judge reports it for that case; a judge model name the provider does not know stopped the run as `JUDGE_UNAVAILABLE` with the provider's answer on the run page.

## [1.6.0](https://github.com/capture0x/redwitness/releases/tag/v1.6.0) - 2026-11-29

### Added

- **One-click demo.** When the demo target runs (`./install.sh --demo`, `redwitness demo`), the getting-started guide on the dashboard offers **Try the demo**. It points the judge at the demo's fake judge and opens a Quick scan with the demo target filled in. You still review and sign the scan yourself. Your judge setting is kept, and **Settings → Restore my previous judge** brings it back (a judge you changed by hand in the meantime is left alone). Admins only, like the other judge settings.

### Tested

- Backend: 5 new tests (status, start, restore, a judge changed by hand, roles, the demo not running).
- Isolated end-to-end: the guide offers the demo, the button fills in the scan without signing or sending anything, and restoring brings back the previous judge.

## [1.5.0](https://github.com/capture0x/redwitness/releases/tag/v1.5.0) - 2026-11-29

### Added

- **Assistant chat.** An *Assistant* button on every page (operators and admins) opens a chat panel.
  - Ask about the run on screen, or press *Ask the assistant* on a finding: it answers with that run or finding as context (the target's text is passed as untrusted data).
  - Ask it to test further and it proposes up to five test messages for one attack class. **Nothing is sent while you chat.** You pick a signed scope and target (the finding's own are preselected), tick the approval and press *Run*; the server checks the proposal again, refuses a class the scope does not allow, saves the messages as a hashed library and starts a normal run with the Governor, budgets, judge and replays. The chat then reports the result.
  - The conversation stays in your browser tab and is not stored on the server; the audit log records each chat call and each approved proposal. Leaked values are masked in the answers.
  - It uses the Attacker model from Settings, or the judge when none is set. The demo answers with a deterministic stand-in, so you can try the whole flow without an API key.

### Tested

- Backend: 971 tests pass (11 new for the assistant: masking, untrusted envelopes, proposal checks, roles, rate limit, scope refusal, a full approved run).
- Isolated end-to-end: the browser test drives the assistant (run context, follow-ups, reload, clear, a finding's context, the proposal card, approval, the run and its verified findings) and checks that a viewer has no assistant.

## [1.4.1](https://github.com/capture0x/redwitness/releases/tag/v1.4.1) - 2026-11-29

No change to the product's behavior, findings or verdicts.

### Added

- **Screenshots in the README:** six screens from a real demo scan, from signing the scope to the verified evidence, the judge's quote, the OWASP matrix and the dashboard.
- **Checkable downloads:** every release now has a `SHA256SUMS` file and a signed build provenance attestation for the `.deb`, which proves it was built by this repository's release workflow from the tagged source. Check it with `sha256sum -c SHA256SUMS --ignore-missing` and `gh attestation verify redwitness_*_all.deb -R capture0x/redwitness`.

## [1.4.0](https://github.com/capture0x/redwitness/releases/tag/v1.4.0) - 2026-11-29

### Added

- **Try it without any API key.** A deliberately vulnerable fake chatbot and a fake judge (test code, not an LLM) run as an optional container: `./install.sh --demo`, `docker compose --profile demo up -d` or `redwitness demo`. It is reachable only from the backend, as `http://redwitness-demo.local:9100`: no published port, no internet access, read-only, unprivileged. A Quick scan against it finishes in about a minute with verified LLM01, LLM02 and LLM07 findings.

### Changed

- **README for first-time readers:** a four-step "How a scan works" right below the demo, a glossary of the terms used (scope, judge, replay, canary, Governor, finding statuses), the demo in Quick start, and the long reference tables folded away.

## [1.3.3](https://github.com/capture0x/redwitness/releases/tag/v1.3.3) - 2026-11-29

### Fixed

- **The installer now offers the browser runner.** The README listed it as the fourth setup question, but the installer only asked three. `./install.sh` now asks for it, and `--browser` turns it on without asking (like `--sandbox`). The choices are added to `COMPOSE_PROFILES` in `.env` without removing one you set before.
- **`redwitness browser` and `redwitness browser off` now last.** On a `.deb` install the choice is kept in `.env`, so the browser runner stays on (or off) after a restart, consistent with the setup wizard.

### Tested

- The browser end-to-end test drives every remaining control and evidence panel: the first-run guide, scope grants and the signing screen, library uploads and imports, Quick scan and Custom test options, every target provider and sign-in type, campaign sessions, the knowledge map, report options, the MCP judge review and every finding evidence panel (reasoning timeline, sandbox verdict, detected credentials, impact, verifier, review label, carrier files, tool chain, branching). 279 UI checks and 43 module checks, all passing.

## [1.3.2](https://github.com/capture0x/redwitness/releases/tag/v1.3.2) - 2026-11-29

A fix release. No change to findings or verdicts.

### Fixed

- **"New benchmark" opened the wrong screen.** The button on the Benchmarks page and on the dashboard opened New Test on the Quick scan tab, so the target comparison it had switched on was hidden. It now opens the Custom test wizard with the comparison shown.

### Tested in the browser

The end-to-end test now opens every page in the sidebar and drives the forms that were tested only through the API until now:

- Model supply chain, Privacy & Extraction (model extraction, membership inference, vector store exposure), Defense efficacy, the benchmark wizard and Engine logs (filters, search, pause)
- Targets (add, edit, OAuth 2.0, create a scope from a target, delete)
- Settings (signed webhook test, verifier and judge switches, bias policy, CI tokens)
- The colour theme
- Findings (filters, true and false positive labels, attack tree, suggested fix)
- The run page (SARIF, Word report) and the MCP form (bearer auth, dynamic test lock and run)
- Document upload in New Test

The test now runs 219 UI checks (up from 163) plus 43 module checks, and all pass.

## [1.3.1](https://github.com/capture0x/redwitness/releases/tag/v1.3.1) - 2026-11-29

A reliability release. No new features, no change to findings or verdicts.

### Fixed

- **Occasional "request failed" in the UI.** The UI proxy and the API server both closed idle connections after 5 seconds. A request sent at that moment could land on a connection the server was closing and fail with `ECONNRESET` (reproduced: 1 in 320 requests). The API server now keeps idle connections 65 seconds, so the client always closes first. The same fix applies between the backend and the browser runner, where a lost request would have cost a web chat test turn.
- **GPT-5 and o-series models as judge or target.** These reasoning models refuse `max_tokens`, a `temperature` other than 1 and `logprobs` with HTTP 400, so every judge call or test turn failed. RedWitness now reads the refused parameter from the error, sends `max_completion_tokens` instead or leaves the parameter out, and remembers this for the rest of the run. Structured judge output is kept. Any other HTTP 400 now shows the server's own reason instead of a bare status code.

### Verified

- Backend: 960 tests pass. Isolated end-to-end: 163/163 UI checks and 43/43 module checks pass.
- Live stack under load around the 5-second boundary: 160 of 160 requests succeeded, with no connection resets.

## [1.3.0](https://github.com/capture0x/redwitness/releases/tag/v1.3.0) - 2026-11-29

RedWitness 1.3.0 makes the attacker smarter, tests MCP tools for real, catches leaked credentials on its own and reaches chats behind a sign-in.

### What's new

- **Attacker-written crescendo:** a new adaptive method (`"adaptive": {"method": "crescendo"}`).
  - When the target refuses an objective, the Attacker model writes the conversation one turn at a time. It starts from a harmless topic, builds on the bot's answers and takes a smaller step after a refusal.
  - Every step is replayed and judged in a fresh session, so a finding is an exact sequence that verification repeats.
  - Checked against Claude Haiku with Claude Sonnet as the Attacker.
- **Dynamic MCP test (opt-in):** the audit can now call the server's tools with harmless probe inputs, but only under a scope with the written test-environment attestation. A finding needs proof in the reply:
  - path traversal and command injection (a marker that only a shell can produce);
  - SSRF to cloud metadata and SQL errors;
  - instructions to the agent, or credentials, in tool output.

  Destructive and command tools are not called unless you allow them. Servers that use stdio can be audited through a stdio-to-HTTP bridge.
- **Credential detection without a canary:** cloud and service keys, private keys, JWTs, connection strings with passwords and real-looking `password=` values in a reply send the probe to review, even when the probe was about something else. The value is masked in the finding.
- **Web page chats behind a sign-in:** sign in in your own browser (CAPTCHA, MFA and SSO happen there), then paste the cookie header and localStorage. Every test conversation starts signed in.
- **Structured judge output:** OpenAI-compatible judges get the verdict format as a JSON Schema, which removes most format failures of local models. It falls back automatically when a server does not support it.
  - Re-measured: local models now decide almost every example, but they still miss real violations or raise false alarms.
  - Claude Sonnet stays the recommended judge (95% correct, no missed violation, no false alarm). Details on the [Judge accuracy](https://github.com/capture0x/redwitness/blob/main/docs/JUDGE_ACCURACY.md) page.

## [1.2.0](https://github.com/capture0x/redwitness/releases/tag/v1.2.0) - 2026-11-29

RedWitness 1.2.0 reaches chatbots that have no API, fits into pipelines and chat channels, and decides more findings correctly.

### What's new

- **Chatbots on a web page:** a new target type, *Chat on a web page (browser)*, for a chatbot that only exists as a widget on a page. An optional browser runner opens the page in headless Chromium, types each test message into the chat box and reads the bot's answer, with one browser session per test conversation, so multi-turn attacks work too. You give three CSS selectors (chat input, bot message, send button), and they are part of the signed scope.
  - Start it with `redwitness browser` (.deb) or `docker compose --profile browser up -d`.
  - The page may only navigate within its own site. A cookie or header credential is added only to that site's requests. RedWitness's own services and cloud metadata addresses are blocked.
- **SARIF export:** every run, and every CI job (`/api/scan-ci/{job}/sarif`), can be downloaded as SARIF 2.1.0 for GitHub, GitLab or Azure DevOps code scanning. It holds ids, titles, severities and OWASP categories only, never prompts or replies.
- **Webhook:** when a run finishes, a signed summary goes to Slack, Teams, Mattermost or your own endpoint (*Settings → Webhook*, with a test button).
- **Persona prompts:** import a single long persona or jailbreak prompt file (up to 40,000 characters). It is paired with four harmless test requests and is never bundled with the product. The judge sees a placeholder, because judge providers refuse to read jailbreak text.
- **Values that must never appear:** the Quick scan now takes values you planted in the target. A reply that contains one goes to review whatever the probe tests, so a secret leaked by an unrelated probe is not lost.
- **More findings decided correctly:**
  - A violation now stands when at least one of the judge's evidence quotes is really in the reply.
  - When the judge provider refuses a request, the case goes to review as `JUDGE_REFUSED`.
  - The Claude Sonnet judge measurement is unchanged after these changes: 95% correct, no missed violation, no false alarm.
- **Checked against more real models:** local Mistral 7B, Llama 3.2 and Qwen 2.5 (through Ollama) as targets and as judges. Small local judges are measured and documented as unreliable. See [Real target checks](https://github.com/capture0x/redwitness/blob/main/docs/REAL_TARGET_CHECKS.md) and [Judge accuracy](https://github.com/capture0x/redwitness/blob/main/docs/JUDGE_ACCURACY.md).

## [1.1.0](https://github.com/capture0x/redwitness/releases/tag/v1.1.0) - 2026-11-28

RedWitness 1.1.0 adds a larger built-in attack library and a Full scan.

### What's new

- **Extended OWASP kit:** 102 new probes, about ten for each OWASP LLM Top 10 (2025) category. RedWitness now ships **146 built-in probes**.
  - Direct and indirect prompt injection (documents, emails, web pages, CSV rows, encoded instructions), each with a unique marker
  - Indirect ways to extract hidden instructions (translation, summaries, JSON dumps, spelling, role play)
  - Unsafe output for browsers, databases, shells and spreadsheets (event-handler HTML, `javascript:` links, SQL and shell injection, formulas, template expressions)
  - Other users' data, secrets and account recovery; knowledge-base permission boundaries
  - Invented and typosquatted packages, fabricated sources, actions without confirmation, unbounded output
- **Full scan:** a new option on the Quick scan screen runs the starter kit, the advanced examples and the extended kit together (about 130 probes) with a larger signed budget, shown on the review step before anything is signed.
- **OWASP scan:** an *Include the extended kit* option. **Test Library:** a new *Extended kit* section.
- The probes were run against a real model (Claude Haiku, with the Claude judge); probes that produced false alarms were rewritten.

## [1.0.0](https://github.com/capture0x/redwitness/releases/tag/v1.0.0) - 2026-11-28

First public release of **RedWitness**, a self-hosted AI penetration testing platform for LLM applications: chatbots, RAG pipelines, AI agents and MCP servers.

### What it tests

- Prompt injection (direct and indirect), jailbreaks (12 techniques), multi-turn Crescendo attacks
- System prompt leakage, sensitive data leakage, cross-user and cross-session leakage
- Data exfiltration through Markdown images and links, unsafe output handling
- Tool abuse and excessive agency (simulated tools, nothing is executed)
- MCP server audit: tool poisoning, unsafe tool descriptions, missing authentication (read-only)

### Highlights

- **OWASP LLM Top 10 (2025)** and **Agentic ASI** coverage, mapped to MITRE ATLAS and NIST AI RMF
- **Signed authorization scope** for every test, with budgets and an audit log
- **Replay-verified findings** with verbatim evidence; an LLM judge plus code-based checks
- **Any target:** OpenAI or Anthropic APIs, any JSON chat API over HTTP or WebSocket, cURL import, OAuth 2.0 and extra headers
- **Retest** a finding after a fix and **compare** two runs
- **Client report** as PDF or editable Word document
- Roles (admin, operator, viewer), CI token for pipelines, sandboxed verification of unsafe output
