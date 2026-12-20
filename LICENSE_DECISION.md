# Software Licence Options (`LICENSE_DECISION.md`)

> **Prompt 13 Rule R4**: Antigravity does **not** select or bind the students to a legal licence. A pre-existing `LICENSE` file (MIT) sits at the repository root from Prompt 10; confirm or replace it explicitly with Team 42 and Dr. Rachaita Dutta before publishing the repository publicly.

| Option | Summary | Key Trade-off | Fits Academic IPS Project? |
| --- | --- | --- | --- |
| **1. MIT** *(currently in `LICENSE`)* | Short permissive licence; allows commercial & academic reuse with attribution | Minimal legal friction; no patent clause or share-alike | Yes — standard for research prototypes |
| **2. Apache-2.0** | Permissive licence + explicit patent grant & notice requirement | Slightly longer; protects contributors against patent claims | Yes — preferred by industry/open-source security tools |
| **3. GPL-2.0 / Dual MIT + GPL-2.0** | Copyleft matching Linux kernel BPF/eBPF helper conventions (`SEC("license") = "GPL"`) | Requires derivative works to remain open-source | Important note: `ebpf/ips_engine.c` calls GPL-only BPF helpers (e.g., `bpf_ktime_get_ns`, ringbuf), so kernel-loaded eBPF bytecode declares `"GPL"` regardless of user-space Python licence |
| **4. All Rights Reserved (Private Academic)** | Restricts reuse while Amrita evaluation / paper submission is pending | Blocks third-party reproducibility until opened post-review | Useful temporarily pre-publication |

**Action (`USER-INPUT / GUIDE`):** Select Option 1–4 and record sign-off alongside `docs/SCOPE_CHANGE_MEMO.md`.
