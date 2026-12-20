# Synopsis Reference Numbering Fixes (`docs/SYNOPSIS_FIXES.md`)

> **Issue Identified (Prompt 13 D2)**: In the approved synopsis (`Drift_Resilient_Inline_IPS_Synopsis_1.docx`, currently pending upload to `docs/source_documents/` per `TODO_USER`), the literature-review table reportedly reused reference number **`[1]`** across multiple consecutive entries (**rows 10–13**).
> **Honesty Rule**: Because the original `.docx` file is **not** currently present in `docs/source_documents/`, exact author/title strings for rows 10–13 of the synopsis table **cannot be invented**. This file records the exact renumbering rule and slot table used in `report/ProjectReport.docx`, to be cross-checked once the student uploads the original `.docx`.

---

## 1. Renumbering Rule Applied in `report/ProjectReport.docx`

- Every unique cited work receives **one strictly unique, monotonically increasing numeric key `[1]..[N]`** mapped directly to `paper/references.bib` and `paper/references_status.csv` (`37/37` verified primary entries — **zero duplicate `[1]` tags, zero uncited entries, zero unverified entries**).
- Placeholder verification checklist once `docs/source_documents/Drift_Resilient_Inline_IPS_Synopsis_1.docx` is uploaded:

| Original Synopsis Table Row | Reported Issue | Action in `report/ProjectReport.docx` | Status |
| --- | --- | --- | --- |
| Rows 1–9 | Unique numbering | Mapped sequentially `[1]`–`[9]` to verified BibTeX keys | `TODO_USER_CROSSCHECK` (source `.docx` absent) |
| **Row 10** | Reused `[1]` | Re-assigned unique key `[10]` (never reusing `[1]`) | `TODO_USER_CROSSCHECK` (source `.docx` absent) |
| **Row 11** | Reused `[1]` | Re-assigned unique key `[11]` (never reusing `[1]`) | `TODO_USER_CROSSCHECK` (source `.docx` absent) |
| **Row 12** | Reused `[1]` | Re-assigned unique key `[12]` (never reusing `[1]`) | `TODO_USER_CROSSCHECK` (source `.docx` absent) |
| **Row 13** | Reused `[1]` | Re-assigned unique key `[13]` (never reusing `[1]`) | `TODO_USER_CROSSCHECK` (source `.docx` absent) |
| Rows 14–25 | Synopsis base refs | Mapped sequentially `[14]`–`[25]` | `TODO_USER_CROSSCHECK` (source `.docx` absent) |
| Additions `[26]`–`[37]` | Added verified literature (`TQH-C2`, `CESNET`, `IoT-23`, `CTU-13`, `Engelen 2021`, `Liu 2022`, etc.) | Appended from `paper/references.bib` | `VERIFIED (37/37)` |
