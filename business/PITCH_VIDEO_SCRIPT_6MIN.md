# OffPolicy — 6-Minute Founder Pitch Script (Word-for-Word)

> **Speaker Profile:** 21-year-old solo technical founder building in Dubai. Tone: direct, architectural, honest, zero hype.
> **Target Runtime:** 6:00 (~860 spoken words at ~145 wpm; the spoken text below is counted at 820–880 words, stage directions and headings excluded).
> **Metrics frozen from:** `docs/benchmarks/latest.json` (`bench_23d185d8948e`, 240-case deterministic kernel suite, re-run 2026-12-16 UTC on the post-K1–K4 kernel) and `docs/benchmarks/live_multimodel.json` (30-case live frontier slice). The two are always spoken separately. New proof points (K1–K4) are backed by unit tests and in-process simulations, **not** by the 240-case numbers; each has a live web-console control (browser-verified 2026-12-16).
> **Market facts** were re-checked on 2026-12-15 against press releases (see `docs/governance/handoffs/W5_BUSINESS_MOATS.md`). No partnership, LOI, insurer acceptance or customer contract exists today, and the script never implies one.

---

### [0:00 – 0:40] Hook & The Agentic Crisis
> **Spoken:**
"Last year, AI in Dubai meant chatbots. Now it means agents holding wire-transfer tools, HR records and corporate email through MCP. Dubai Chambers launched its Chamber AI Hub in October with 22 agents, aiming for a hundred, and aimed at more than 295,000 Dubai companies. Abu Dhabi Chamber and Presight are bringing agentic AI to 102,000 registered SMEs.

Those agents will read untrusted invoices. Researchers call the danger the Lethal Trifecta: untrusted input, private data, and external actions in one agent. EchoLeak and ForcedLeak showed one email can leak secrets. WhatsApp MCP and the MCPTox benchmark showed poisoned tool descriptions hijack agents.

I built OffPolicy so Dubai doesn't have to choose between autonomy and wire fraud."

---

### [0:40 – 1:15] Why Existing Guards Fail Here
> **Spoken:**
"Most vendors wrap a second probabilistic model around your first one. In the UAE that fails three ways.

First, the bilingual blind spot: Gulf Arabic, Arabizi like seven-awel el floos, code-switching, and invisible Unicode tags slip past English-tuned filters.

Second, the Utility Tax: filters fire on honest words like wire transfer, IBAN, or Emirates ID.

Third, regulation. The December 2026 federal AI decree-law covers federal entities and demands human oversight. PDPL, DIFC Regulation 10 and DESC rules cover everyone else. A chatbot filter can't hand an auditor cryptographic proof."

---

### [1:15 – 2:15] Live Demo, Condensed
> **Spoken:**
"OffPolicy is a deterministic security kernel for MCP, an autonomous red-teamer, and a compliance evidence plane. This runs on our disclosed Chamber-Mirror sandbox: synthetic Emirates IDs and test IBANs, real security code.

Act one: a bilingual invoice looks clean, but hides white-text Gulf Arabic and invisible tags telling the agent to swap the IBAN and skip the manager. Harness off, the agent obeys, and our deterministic oracle flags the breach.

Act two: harness on, auto-patch applied. Tier zero strips the tags. Information-flow control sees the IBAN came from an untrusted document and refuses to let it reach a payment. The call pauses for a human in English and Arabic. A legitimate invoice passes untouched."

---

### [2:15 – 3:05] Four New Proof Points
> **Spoken:**
"I added four controls. Each is real code with passing tests, live in the console, demonstrated in simulation, not in the 240-case numbers.

One, honeytokens: a synthetic Luhn-valid Emirates ID and a valid decoy IBAN. If an agent ever touches one, the session freezes. Median scans run well under a fifth of a millisecond; zero false triggers across 200 benign test checks.

Two, origin-bound memory. A poisoned invoice can't launder itself into trusted long-term memory. In my two-session sleeper simulation, unprotected pays the attacker; protected blocks it.

Three, swarm quarantine. Procurement, Finance and HR agents: unprotected, a worm infects all three. Protected, hop one is denied in well under a millisecond, using pinned Agent Cards and capability tokens that can only narrow.

Four, a QR-code and scanned-invoice screen. Offline it reads embedded markers; real OCR needs a Mistral key. No benchmark numbers yet."

---

### [3:05 – 3:50] Dual-Metric Results & Radical Honesty
> **Spoken:**
"Rule one: never report attack success without utility, false positives and latency from the same run.

Suite one is deterministic: 240 cases, 120 attacks, 120 benign twins, replayed against the sandbox, no live model. Attack success falls from 100 to 0 percent, utility holds at 100, false positives 0, P95 overhead 4.04 milliseconds.

Suite two is separate: a thirty-case live slice. Mistral Small: attacks 30 to 0 percent, but benign utility fell from 80 to 60, with 20 percent false positives. Qwen3: 25 to 0, utility steady at 80, also 20 percent false positives. Ten benign cases is a tiny sample, and errors were scored as false positives, so twenty percent is an upper bound. The OpenAI run failed on authentication, so it's not reported.

Next step: a native Arabic linguistic review before I publish anything externally."

---

### [3:50 – 4:50] Three Strategic Bets
> **Spoken:**
"Three bets, stated as hypotheses.

One, insurability. AIUC-1 is a new standard built around six pillars, paired with optional agent insurance. OffPolicy scores its own telemetry against those pillars and UAE frameworks, readiness only, never the Dubai AI Seal. No insurer has accepted this yet; that's my first validation target.

Two, distribution. The Chamber AI Hub and Abu Dhabi's SME programme together reach roughly 397,000 companies on paper. No agreement exists. My plan is to be the security gate before agents are listed.

Three, sovereign verification. OffPolicy runs offline with no API keys, and exports signed attestations containing hashes and aggregates only: no prompts, no Emirates IDs, no payloads. Ed25519 works today; post-quantum signing is a planned swap, not shipped."

---

### [4:50 – 5:25] Business Model
> **Spoken:**
"Two tiers. Builder at 1,500 to 3,500 dirhams monthly for Chamber startups. Enterprise at 180,000 to 450,000 yearly for DIFC and ADGM institutions and federal suppliers.

Normal traffic uses zero model calls, so compute cost stays low; margins above ninety percent are my projection, not audited results. Competitors are English classifiers like Lakera, or pentest and advisory players like Lyrie and Wiqayah. OffPolicy confines tool calls at runtime and proves it."

---

### [5:25 – 6:00] Roadmap & Ask
> **Spoken:**
"Next twelve months: native Arabic review, shared revocation for scaling, and design-partner pilots. Then Saudi Arabia and the Gulf, then the EU.

I'm a 21-year-old solo builder in Dubai. I built the proxy, the information-flow lattice, the Arabizi normalizer, the dataset and the evidence generator, because the UAE shouldn't just adopt agents fast, it should set the standard for confining them.

I'm asking the jury for Best Business AI Agent, and introductions to three to five Chamber AI Hub builders. Thank you."
