# Viva preparation: 60 questions

Read the answers, then say them in your own words. Numbers are from the repository as of 2026-12-30; update 34, 47 and 57 after the VM runs.

## Problem and design

**1. What problem does the project address?**
Blocking malicious encrypted connections at a small gateway, using only packet sizes, directions and timing of the first payload packets. No decryption.

**2. What is an intrusion prevention system, and how is it different from detection?**
Detection raises an alert. Prevention also acts inline, here by writing a DROP verdict that the XDP program applies to later packets.

**3. What is meant by zero-day here?**
The detector is trained on benign traffic only, so it needs no attack signature. It does not mean that every unknown attack is caught.

**4. Why two tiers?**
The kernel tier applies cached verdicts and collects features cheaply. The user-space tier runs the model, which cannot run in that form inside eBPF.

**5. What is XDP?**
A Linux hook that runs an eBPF program on a packet at the driver or generic network layer, before the normal network stack.

**6. Which XDP mode did you test?**
Generic (SKB) mode on veth in one VirtualBox VM. Native mode and physical hardware were not tested.

**7. What features are used?**
For k packets: k sizes, k directions, k-1 inter-arrival times and summary values, 3k+8 numbers. No payload bytes and no IP addresses.

**8. Why checkpoints 4, 8 and 16?**
To act early when the evidence is strong and wait otherwise. These are design choices; choosing them on validation data is still open.

**9. What happens after a benign final checkpoint?**
A BYPASS verdict lets later packets skip processing for 300 s.

**10. How long does a DROP last?**
60 s. A connection that stays open longer can pass data again; the leakage analysis counts such flows.

**11. What does alpha spending mean?**
The false-alarm budget is split over the checkpoints, because three chances to alert add up.

**12. What is the Tier-0 limiter?**
A per-source token bucket for new TCP connections (50 per second), independent of the model.


## Model

**13. Why an autoencoder?**
It learns to reconstruct benign feature vectors. A large reconstruction error marks a flow that does not look like the training data.

**14. What is the architecture?**
A small fully connected network: input, 32, 16, 8, 16, 32, output.

**15. Why one model per checkpoint?**
The input length differs at k = 4, 8 and 16, and short windows should not be padded into one model.

**16. What is INT8 quantization and what did it give you?**
Weights and activations stored in 8 bits. Do not claim compression for every model: the manifest shows no size reduction at k=4.

**17. Does quantization change scores?**
Yes. With dynamic quantization a flow scored in a batch can differ from the same flow scored alone, by up to about 0.015. Live comparisons score one at a time.

**18. How is the threshold set?**
From benign calibration scores: a tail estimate or an order statistic for the target false-alarm rate.

**19. Why do you need many calibration flows?**
To estimate a 0.1 % tail from order statistics you need at least about 1000 flows. With fewer the value is extrapolated.

**20. What data did you train on?**
TQH-C2 testbed D, lab-emulated, with one C2 family (Merlin).

**21. How do you avoid data leakage?**
Session-level splits, benign-only training and calibration, and test data never used to choose anything.

**22. What are your offline results?**
AUROC 0.968 at k=4, 0.997 at k=8 and about 1.000 at k=16. At a 0.1 % target, k=4 recall is 0 (docs/RESULTS_TRACKA_FINAL.md).

**23. Why is high AUROC with zero recall possible?**
AUROC measures ranking over all thresholds. At one very strict threshold no attack may exceed it.

**24. Is offline accuracy enough?**
No. Live traffic in the testbed looked different and most benign flows were flagged.


## Live results

**25. What was the main live replay result?**
C2 recall 73.5 to 74 % at the 0.1 % target with 0 of 200 benign flagged. The registered requirement of 80 % was not met.

**26. What is the confidence interval?**
For 147 of 200 it is about 67.0 to 79.1 %, so even the upper bound is below 80 %.

**27. And at the 1 % target?**
95 to 95.5 % recall with 0.5 to 1 % benign flagged. It is secondary, so it does not turn the failure into a pass.

**28. Do live and offline agree?**
99.5 % or more of decisions agree on the replayed flows.

**29. What happened on testbed benign traffic?**
99.7 % of flows were flagged at 0.1 %. The model does not transfer to this site.

**30. Did recalibrating thresholds fix it?**
Benign flags fell to almost zero, but no replayed or scripted attack was then flagged.

**31. Did site training fix it?**
Not in the pilot: benign flags were low, testbed attacks were missed. It is exploratory and must be repeated on fresh captures.

**32. Why might that be?**
The first packets of attacks and devices are the same TLS handshake from the same library and server, so early features can look alike.

**33. 148 flows got DROP but 81 completed. Why?**
All 81 had nothing left to send: that replay cut each flow at its last checkpoint. A new measurement replays the whole recorded window.

**34. How much traffic do you prevent?**
Not measured yet. The tool exists and the run is pending.

**35. What is S6?**
A pre-registered check that kernel features match offline features. p99 timing and maximum difference exceed the limits, so it fails.

**36. What did the periodicity tracker do?**
It raised 12 alerts on benign periodic traffic per repetition. It only alerts and never blocks.


## Drift and poisoning

**37. What is concept drift?**
Normal behaviour changes over time, so an old threshold becomes wrong.

**38. What is threshold poisoning?**
An attacker slowly shifts the data used for adaptation until attack traffic looks normal.

**39. What are G1 to G4?**
Persistence over windows, agreement across devices of a class, no periodic pattern, and a shadow check on anchor benign and canary attack sets.

**40. Where does the guard fail?**
If 60 % or more of a class is compromised together, the cross-device check passes.

**41. Does the guard adapt to real drift?**
Not shown. In the offline scenarios it accepted no update, which protects against poisoning but also blocks legitimate change.

**42. What does rollback do?**
After an accepted update, if alerts stay very frequent in the next window the old threshold returns. It cannot notice a poisoning that raises no alerts.


## Engineering

**43. What if the engine is overloaded?**
A watchdog sheds load and the kernel passes packets: fail-open. Attacks in that period are missed.

**44. Why fail-open?**
So that a surge cannot cut off the whole network. It is a stated trade-off.

**45. What is the qualification gate?**
Enforce mode is allowed only for the exact models that passed a recorded test; otherwise the engine observes. Unit tested only.

**46. Is memory bounded?**
In a mock soak the histories stay at their limits; one array still grows by 8 bytes per decision. Kernel map memory was not measured.

**47. What kernel bug did you find?**
A connection was recorded as new many times. An unsigned time subtraction is suspected; it is guarded now and awaits a VM rerun.

**48. Why can unsigned subtraction be wrong?**
If the current time is smaller than the stored one, the result wraps to a huge number.

**49. What about IPv6, QUIC and ECH?**
IPv6 is not implemented and QUIC flows are not handled like TCP. ECH hides names, which the features do not use.

**50. Is it resource constrained?**
Designed for it, but only emulated. No Raspberry Pi or router was measured.


## Research

**51. What is novel?**
No claim is established yet. See docs/NOVELTY_VERDICT.md.

**52. What is your contribution then?**
A working prototype and a pre-registered evaluation that shows where early-packet detection, site transfer and guarded adaptation fail.

**53. What is pre-registration and why use it?**
Writing the rules and pass marks before the run, so they cannot be moved to fit the result.

**54. Why not tune until it passes?**
Tuning on test data would make the number meaningless.

**55. What is an ablation?**
Removing or changing one part to see what it contributes. The controlled one uses five seeds and is marked exploratory.

**56. Biggest limitation?**
One dataset with one C2 family, and a model that does not transfer to the testbed.

**57. What would you do next?**
Fresh captures, site model against the gate, leakage measurement, then a second C2 family.

**58. Can it be deployed?**
Not in enforce mode. Observe mode on a lab network is reasonable.

**59. What did AI tools do?**
Answer honestly from docs/AI_DISCLOSURE.md once you have completed it.

**60. What did you yourself do and understand?**
Prepare this answer in your own words: the runs you executed, one bug you followed, and one result that failed.

## Graphs in the IEEE paper, in plain words

- **g_detection**: how much attack traffic each model catches at 4, 8 and 16 packets. More packets usually help.
- **g_progressive**: single checkpoints against progressive ones: recall against packets that got through first.
- **g_matched**: recall when every method is allowed the same false-alarm ceiling. Our method does not win at every point.
- **g_ablation**: what changes when gap scaling or the length mask is changed, over five seeds. The spread is large.
- **g_calibration**: requested false-alarm rate against the rate actually seen.
- **g_drift**: final threshold and what happens to attack recall and benign alarms after a shift.
- **g_tracker**: how often simulated beacons are flagged for different intervals and jitter.
- **g_evasion**: how much an attacker must pad or change traffic to get under the threshold.
- **g_equivalence**: difference between kernel and capture timing per packet position.

## Algorithms

1. Kernel fast path: parse, find the cached verdict, rate-limit new connections, record up to 16 payload packets, emit an event at 4, 8 and 16.
2. Engine: build the vector, score it, compare with the threshold, write DROP or (at 16) BYPASS.
3. Guard: collect a window, detect a shift, apply G1-G4, move the threshold by a bounded step, roll back if alerts stay high.

## Failed criteria: say them first

C2 recall 73.5-74 % (needed 80 %); testbed benign 99.7 % flagged; site training fails the pre-registered test (false alarms go, detections go with them); S6 p99 timing and feature difference; 12 beacon alerts on benign traffic; throughput only on virtual interfaces; no legitimate drift accepted.

## Threats to validity

One attack family; synthetic devices that share a TLS library and server with the attacks; one virtual machine with generic XDP; replayed metadata rather than original ciphertext; test data seen several times.

## If asked about port reuse

A connection that reused the source port of an allowed one used to skip inspection for up to 300 s. It was found by reading the code and fixed: a new SYN now clears the allow verdict, and a block verdict stays. It is tested on the mock kernel, not yet on the VM. UDP is still not covered.
