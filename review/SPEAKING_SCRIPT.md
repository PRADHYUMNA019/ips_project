# 9-Minute Guide & Panel Speaking Script (`review/SPEAKING_SCRIPT.md`)

> **Target Pacing**: ~8.5 to 9.5 minutes (~130 words/minute), written in clear, jargon-light English for a general computer-science / engineering review panel. Each technical term is defined once when introduced (matching `review/GLOSSARY.md`).

---

### Slide 1 — Title & Scope Transparency (~0:35)
"Good morning/afternoon. My project working title is *Drift-Resilient On-Device Inline Intrusion Prevention for Encrypted Traffic in Resource-Constrained Smart Systems Against Zero-Day Attacks*. Right up front, I want to state our exact verification boundary: everything that runs in Python, static C compilation, and offline experiments on real public encrypted datasets is complete and reproducible today on Windows; running the kernel fast path inside a live Linux Virtual Machine is the single remaining step, Prompt 7, and we also provide three scope-calibrated title options for guide approval."

### Slide 2 — The Problem: Encrypted IoT Traffic & Inline Constraints (~0:45)
"Smart-home and building networks connect sensors, plugs, thermostats, and cameras through a local gateway. Nearly all modern traffic uses TLS encryption, so traditional deep-packet inspection cannot read payloads without breaking encryption. At the same time, an **inline Intrusion Prevention System (IPS)** sits directly in the packet path — unlike a passive detector, it must decide within the first few packets whether to forward or block a **flow**, meaning a two-way conversation identified by its IP addresses, ports, and protocol, without causing false alarms that disconnect legitimate sensors."

### Slide 3 — The Research Gap (~0:45)
"When we surveyed 34 verified papers across networking and security, we found a clear gap between individual building blocks. Kernel packet filters using **eBPF** and **XDP** — Linux's safe, driver-level packet hooks — typically run supervised rules or trees trained on known attacks. Conversely, unsupervised **autoencoders** — small neural networks trained only on normal traffic that flag high reconstruction error — are usually passive and vulnerable to **concept drift**, when normal behaviour shifts after a firmware update, and **data poisoning**, where an attacker slowly shifts traffic to trick an adaptive threshold into ignoring real attacks."

### Slide 4 — Project Objectives & Four Scoped Contributions (~0:40)
"Our architecture addresses that gap by combining four incremental mechanisms into one auditable pipeline: first, **progressive early-flow checkpoints** at 4, 8, and 16 payload packets; second, a four-gate **poisoning-aware drift guard** (`G1` through `G4`); third, a two-timescale defense pairing early-flow scoring with a cross-connection **Slow-C2 periodicity tracker** evaluated against a white-box adaptive attacker; and fourth, rigorous calibration comparing **Extreme Value Theory (EVT)** against **split-conformal prediction** alongside cross-domain IoT testing."

### Slide 5 — Two-Tier System Architecture (~0:50)
"Slide 5 shows the two-tier design from `docs/ARCHITECTURE.md`. Tier 1 is our C fast path (`ebpf/ips_engine.c`). It tracks a canonical bidirectional flow key so client-to-server and server-to-client packets hit the same `232`-byte state record, enforces cached `DROP` or `BYPASS` verdicts with time-to-live expiry, and fails open (`XDP_PASS`) if overloaded. At payload packets 4, 8, and 16, it emits one compact event over a ring buffer to Tier 2 in Python, which runs an **INT8-quantized** (8-bit integer, `14.82` KB) autoencoder in `~44.1` microseconds on this laptop and writes a sticky `DROP` or late `BYPASS` verdict back to the kernel map."

### Slide 6 — Shared Feature Schema, Masking & Calibration (~0:45)
"Both tiers share a single 56-feature specification (`3N+8` at `N=16`) containing only packet payload sizes, directions, and log-scaled inter-arrival times — never IP addresses, ports, or TLS fingerprints that could leak lab topology. For short flows with fewer than 16 packets, we mask out trailing zero-padded slots (`BUG-01`). To set low false-positive thresholds without Gaussian assumptions, we compare **Extreme Value Theory** — fitting a Generalized Pareto curve to the top 10% benign tail — against **split-conformal prediction**, which gives finite-sample guarantees down to $1/(n+1)$."

### Slide 7 — Poisoning-Aware Drift Guard (`G1–G4`) & `SlowC2Tracker` (~0:50)
"When normal traffic drifts, static thresholds raise false alarms, yet naive retraining lets a 'boiling-frog' attacker inflate the threshold. Our guard requires four checks before accepting an update: `G1` multi-window persistence, `G2` cross-device quorum across at least 60% of devices in a class, `G3` non-periodicity, and `G4` shadow validation against frozen benign Anchor and attack Canary sets, capped by a bounded step factor $\gamma = 1.30$ and automatic rollback. In parallel, `SlowC2Tracker` monitors inter-connection timing across 8 or more connections to catch periodic Command-and-Control beacons."

### Slide 8 — Datasets & Pre-Registered Offline Protocol (~0:40)
"Before touching any test data, we froze our experimental plan in git (`commit 2db779a`) and logged every test-set read in `TEST_ACCESS.log`. We use two real CC-BY-4.0 public packet-capture datasets on `D:\ips_data`: **TQH-C2 Testbed D** (`1.70` GiB raw pcaps, `11,046` flows of encrypted Merlin HTTP/2-over-TLS C2 across 4 beacon intervals up to 1 hour and 3 jitter levels), partitioned strictly by capture with zero capture overlap, and **Aposemat IoT-23** (`1,447` benign flows from real Philips Hue, Amazon Echo, and Somfy smart-home devices). Notice we say *unseen-by-the-model, trained on benign only* — never claiming CVE zero-day exploit detection."

### Slide 9 — Honest Verification Matrix: What Is Done vs. Pending (~0:35)
"Slide 9 separates what actually ran here (`V1`), what compiled statically (`V2-compile`), and what awaits the Linux VM (`V2`). All Python modules pass `118` automated unit, property, and fuzz tests with `84%+` branch coverage; `ebpf/ips_engine.c` compiles cleanly to eBPF ELF bytecode via `zig cc` with zero warnings and passes 9 static verifier guards plus 50-trace C-to-Python equivalence; live Linux kernel loading and namespace throughput remain pending Prompt 7."

### Slide 10 — Real Offline Results: RQ1 & RQ2 Detection and Progressive Savings (~0:50)
"Slide 10 presents our pre-registered TQH-C2 D offline results (`5` seeds `42–46`). On unseen Merlin HTTP/2-over-TLS C2 flows reaching each checkpoint, the INT8 Autoencoder achieves `0.9658` AUROC at `k=4`, `0.9967` at `k=8` (`0.9852` recall at `1%` target FPR), and `0.9999` at `k=16`, compared against Isolation Forest (`0.9849`), One-Class SVM (`0.9996`), and Random (`0.5083`). Crucially, because `36.97%` of real C2 connections end before 16 payload packets, progressive `[4, 8, 16]` boosts end-to-end recall from `0.6309` (`single_k16`) to `0.9497`, cuts leaked C2 packets from `15.01` to `8.15`, and slashes median verdict delay from `31.022` seconds to `0.016` seconds at `0.01192` benign FPR."

### Slide 11 — Real Offline Results: RQ3 Calibration, RQ4 Drift & `SlowC2Tracker` (~0:50)
"Slide 11 highlights three honest findings, including where methods fail. First, on held-out TQH-C2 benign captures, EVT (`0.01084`) and split-conformal (`0.01043`) track target $\alpha = 0.0100$ accurately while `mean + 3σ` miscalibrates (`0.02002`), and conformal hits its theoretical $1/(n+1) = 0.000512$ floor at $\alpha = 0.0001$. Second, zero-shot transfer from lab HTTPS onto IoT-23's `72.7%` UDP traffic fails (`1.0000` FPR), proving new device classes require site-specific baseline training; under poisoning (`S3`, `S4`), `guarded_G1_G4` preserves `1.0000` canary recall while unguarded ADWIN collapses to `0.1043`–`0.2000`. Third, `SlowC2Tracker` flags `16/16` eligible 30s/300s C2 pairs with `0/37` TQH-C2 benign false positives, but gets `0%` recall on 1800s and 3600s beacons inside 1-hour captures."

### Slide 12 — Software Engineering Rigour, Bug Hunt & 28-Mutant Audit (~0:35)
"To ensure our code is trustworthy, we ran `ruff`, `mypy`, `bandit`, `vulture`, and `radon`, found and fixed 11 real bugs (`BUG-01` to `BUG-11`, including IPv4 fragment guards in both C and Python, C-header single-source generation, and user-space event deduplication), and tested our test suite itself with `28` adversarial code mutations — killing all `28 / 28` mutants (`0` survived)."

### Slide 13 — Limitations, Failure Boundaries & Title Decision (~0:35)
"We document every limitation openly in `docs/LIMITATIONS.md` and `docs/SELF_REVIEW.md`: TQH-C2 is lab-emulated; coordinated compromise of $\ge 60\%$ of a device class (`Scenario S4`) bypasses `G2` and is bounded by `G4` and step cap $\gamma = 1.30$; no physical Raspberry Pi has been measured (`docs/RESOURCE_MODEL.md` reports `1.677` MiB BPF map RAM and separates laptop measurements from analytical estimates); and `docs/TITLE_DECISION.md` presents three scope-accurate titles for your decision."

### Slide 14 — Remaining Work Plan: Ready-to-Run Prompt 7 Linux Pack (~0:30)
"Everything needed to make Prompt 7 fast and low-risk is ready in `docs/LINUX_RUNBOOK.md`: a 5-second `linux_preflight.sh` checker, exported `< 200 KB` INT8 models in `artifacts/models_v1/`, SHA-256 manifests to reuse `D:\ips_data\processed` without re-downloading, and fixes for the 10 likeliest VM/BCC issues."

### Slide 15 — Summary & Verified References (~0:25)
"In summary: we have a complete, statically verified two-tier architecture, `28/28` mutation-tested Python code, pre-registered real offline C2 and IoT-23 results, and a traceable 34-reference paper draft where every Linux metric is transparently marked `[PENDING — Prompt 7]`. Thank you — I welcome your questions."
