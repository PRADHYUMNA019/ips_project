# Status of every tracked item (2026-12-30)

Items follow the categories of an external 124-item tracker. That file is not in this repository, so this list is rebuilt from its summary; counts differ and the optional extensions are not listed.

`Done` means implemented and checked at the level stated, which is often unit tests only. `Not met` means measured and failed. `VM needed` can only be closed on Linux.

| Status | Items |
|---|---:|
| Done | 35 |
| Partial | 18 |
| Not met | 11 |
| VM needed | 17 |
| Open | 26 |
| **Total** | **107** |

## A. The 12 failed checks

| Item | Status | Note |
|---|---|---|
| E10 connection recreated many times | VM needed | guard added to ips_engine.c; rerun L6 |
| E16 VM script not executable | Done | fixed in 7b52115 |
| L03 C2 recall below 80 % | Not met | 73.5-74 %; do not tune on test |
| L07 too few calibration flows for front-loaded thresholds | Not met | needs more benign captures |
| L17 site model misses local attacks | Not met | exploratory pilot; fresh captures needed |
| M04 incomplete enforcement run accepted | Done | stricter gate and unit test, 2026-12-30 |
| G08 genuine drift adaptation | Not met | no legitimate update accepted offline |
| V02 S6 p99 timing | Not met | needs a VM change and rerun |
| V03 S6 maximum feature difference | Not met | needs a VM change and rerun |
| V06 beacon alerts on benign traffic | Not met | alert-only; 12 per repetition |
| V07 L6 throughput stalls | VM needed | also stalled with do-nothing XDP, so the flow-idle fix may not solve it |
| P02 documents contradict the code | Done | stale statements corrected 2026-12-30; recheck after VM runs |

## N1. Site-specific learning

| Item | Status | Note |
|---|---|---|
| Frozen model evaluation | Done |  |
| Threshold recalibration | Done | exploratory |
| Site-training pilot | Done | exploratory |
| Controlled ablation | Done | five seeds, exploratory |
| Independent training captures | VM needed | run_items_1_2.sh |
| Independent validation captures | Open | not in the current pre-registration |
| Independent calibration captures | VM needed | script step 3 |
| Independent test captures | VM needed | script step 4 |
| Calibration sample sufficiency | Partial | gate requires 500 benign flows |
| Combined original and local training | Open |  |
| Per device class comparison | Open |  |
| Unseen benign application | Open |  |
| Independent deployment environment | Open |  |
| Local attack discrimination | Not met |  |
| Qualification before enforce | Done | unit tests only |
| Reliability and abstention | Partial | unqualified falls back to observe |
| Confidence intervals and seeds | Partial | intervals yes; site-model seeds not run |

## N2. Drift resilience

| Item | Status | Note |
|---|---|---|
| Guarded adaptation | Done | unit tests |
| Poisoning demonstration | Done | exploratory |
| Rollback in the live adapter | Done | unit tests only |
| Gradual legitimate drift | Not met | not accepted offline |
| Abrupt legitimate drift | Not met | not accepted offline |
| Firmware-like change | Open |  |
| Independent contamination test | Open |  |
| Shadow candidate validation | Done | G4, unit tests |
| Recovery time | Open |  |
| Model version restore | Partial | previous threshold only |
| Comparison with published drift methods | Partial | plain ADWIN only |
| Detection check after adaptation | Open |  |

## N3. Receiver-verified prevention

| Item | Status | Note |
|---|---|---|
| Historical DROP analysis | Done |  |
| Receiver byte counting | Done |  |
| Partial bytes | Done |  |
| Full recorded-window replay | Done |  |
| Replay unit tests | Done |  |
| Complete enforcement run | VM needed | script step 2 |
| Strict completeness check | Done | new |
| Transactions beyond 16 packets | Open | dataset keeps 16 |
| Matched observe and enforce | VM needed | control plus 3 repeats |
| Unique application delivery | VM needed | server byte counts |
| Delivery after verdict expiry | Partial | flows over 60 s are counted |
| Disruption of benign traffic | VM needed | benign class in the same run |
| Prevented bytes percentage | VM needed |  |
| Uncertainty | Open | add when results exist |
| Final evidence | VM needed |  |

## N4. Intervention timing

| Item | Status | Note |
|---|---|---|
| Checkpoints 4, 8, 16 | Done |  |
| Equal allocation | Done |  |
| Front-loaded allocation | Done |  |
| Validation-chosen allocation | Open | needs development attack data |
| Remaining communication estimate | Open |  |
| Decision reliability estimate | Open |  |
| Enforcement delay estimate | Partial | kernel-to-verdict time is recorded |
| Resource-aware assessment | Open |  |
| Confidence-only policy | Open |  |
| Load-only policy | Open |  |
| Combined policy | Open |  |
| Independent evaluation | Open |  |
| Novelty check | Partial | two searches; no claim |

## Performance and demonstration

| Item | Status | Note |
|---|---|---|
| Longest-first replay | Done |  |
| Duration estimate | Done |  |
| Selective phases | Done |  |
| Quick mode | Done |  |
| INT8 inference | Done |  |
| Bounded decision history | Done |  |
| L6 throughput | VM needed |  |
| S6 timing equivalence | Not met |  |
| Long-run memory | Partial | mock soak: 8 bytes per decision; VM soak open |
| Bounded in-memory histories | Done | JSONL files on disk still grow |
| CPU comparison | VM needed |  |
| Kernel map memory | VM needed | bpftool |
| Peak and steady memory | VM needed |  |
| Start-up time | Partial | 0.04 s engine construction on the sandbox, imports excluded |
| ONNX initialisation | Partial | inside that figure |
| Tail latency | Open |  |
| Before and after comparison | Open |  |
| Demo preflight | Partial | linux_preflight.py exists |
| Demo under three minutes | VM needed |  |
| Safe shutdown and recovery | VM needed |  |

## Papers, documents, viva

| Item | Status | Note |
|---|---|---|
| Literature survey update | Partial | new works seen, not read |
| Related paper verification | Partial |  |
| Second malware family | Open | needs a dataset |
| Novelty comparison matrix | Done | NOVELTY_VERDICT.md |
| NOVELTY_VERDICT.md | Done |  |
| LIMITATIONS.md | Done |  |
| COMPLETION_STATUS.md | Done | points here |
| Ablation graph | Done |  |
| IEEE paper | Partial | current to today; needs VM results |
| Main paper | Partial | same |
| Project report | Open | after VM results |
| Slides | Open | after VM results |
| Speaking script | Open | after VM results |
| Consistent numbers everywhere | Partial |  |
| AI disclosure | Partial | draft; authors must complete |
| 60 viva questions | Done | VIVA_PREP.md |
| Reproducibility check | Open | at the end |
| Submission checklist | Done | below |

## VM runs still needed

1. `bash scripts/run_items_1_2.sh` (enforcement leakage, training and test captures), then commit and push.
2. `sudo env "PATH=$PATH" python3 scripts/run_live_detection.py --only L6`, then commit the new results folder.
3. Later, after code changes: S6 rerun, kernel map memory (`bpftool map show`), CPU and memory under load, qualification fallback check, demo timing.

## Submission checklist

- [ ] VM results pushed
- [ ] Every number in paper, report and slides matches a results file
- [ ] Failed criteria stated, not hidden
- [ ] AI disclosure completed
- [ ] Guide's decision on merging to main
- [ ] Tests, lint and claim audit pass on the final commit
