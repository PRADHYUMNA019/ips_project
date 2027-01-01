# Which remaining features are worth having (2027-01-01)

Ranked by what they add to the dissertation for the effort.

## Worth doing

| Rank | Feature | Why it is worth it | Needs |
|---|---|---|---|
| 1 | Measured prevented bytes (M06, M07, M12) | It is the difference between "a verdict was written" and "traffic was stopped" | VM run that is already scripted |
| 2 | Site model on fresh captures with an unseen benign workload (L10, L11, L16) | Tests the project's biggest failure; a pass or a fail are both results | VM captures, then a second workload |
| 3 | Close the BYPASS reuse gap | A host can reuse a source port and skip inspection for 300 s | Your approval of one eBPF edit, then a VM check |
| 4 | Verify the flow-recreation guard (E10, E11) | Wrong flow records can corrupt all later measurements | L6 rerun |
| 5 | Find which gate blocks legitimate drift (G05, G08) | "Drift-resilient" is in the title and is currently not shown | Offline work |
| 6 | S6 timing and feature difference (V02, V03) | The models use timing; a failed equivalence weakens every live claim | VM diagnosis |
| 7 | Second C2 family (R09) | One family cannot support a zero-day statement | A licensed dataset |
| 8 | Fixed-schedule comparison chosen on validation data (T01-T03) | Justifies 4, 8, 16 instead of asserting it | Validation captures |

## Worth doing only after the above

Adaptive intervention timing (T04-T07), context-aware beacon alerts (V06, X04), startup and throughput tuning (V12, V14), a short live view for the demo.

## Not worth it for this submission

Blockchain, a chatbot, federated learning without independent sites, large transformer models, more classifiers just for the count, native BPF packaging (X02) unless startup cost is measured to matter, IPv6 and QUIC beyond stating them as limits.
