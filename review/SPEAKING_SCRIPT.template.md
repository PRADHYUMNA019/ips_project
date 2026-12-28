# Speaking Script (about 9 minutes)

### Title (0:30)
"Good morning. We are Team 42, Pradhyumna and Dhyan. Our project blocks suspicious encrypted flows at a smart-system gateway. Our detection numbers are offline, on public captures, and our kernel work runs in a virtual machine. We will keep those two apart."

### 1. Problem (0:40)
"The traffic is encrypted, so we cannot read it. A prevention system must decide early, without cutting off legitimate devices. Normal behaviour also changes over time, and if the system adapts blindly, an attacker can teach it to accept the attack."

### 2. Related work (0:50)
"Two-stage unsupervised detection already exists, for example HorusEye on programmable switches, so we do not claim that. Our difference is scoring at 4, 8 and 16 packets in a software gateway, and testing threshold updates against poisoning. We have not compared head to head with these systems."

### 3. Contributions (0:30)
"We have four incremental contributions: the early checkpoints, the guard, the beacon tracker with an evasion study, and pre-registered experiments."

### 4. Architecture (0:50)
"The kernel program tracks each two-way flow and sends a small snapshot at 4, 8 and 16 data packets. The Python engine scores it with an autoencoder, which is a small network trained only on normal traffic. A high error means unusual, and the kernel then drops the flow."

### 5. Features (0:35)
"We use only sizes, directions and timing. We leave out addresses and ports so the model cannot memorise our lab."

### 6. Guard (0:50)
"Before a threshold moves, four checks must pass: it persists, most devices of the same type agree, it is not periodic, and reference traffic still behaves."

### 7. Data (0:35)
"We fixed the experiment plan before downloading the data, and kept test captures separate from training."

### 8. Detection results (0:50)
"Progressive checking recalls {{prog_equal_tpr}} of C2 flows against {{single_k16_tpr}} for a check at 16 packets only, because many C2 flows are too short to reach 16. A single check at 8 packets does about as well."

### 9. Fair comparison (0:45)
"We compared methods at the same false-positive rate, after seeing the test results, so it is exploratory. Progressive leads only at the strictest rate. We report that rather than claim it is better in general."

### 10. Live demonstration (0:50)
"Without the guard, repeated attack traffic raised the threshold and the same attack then passed: {{demo_unguarded_after}} blocked. With the guard, {{demo_guarded_after}} were still blocked. This is one run with one attacking host."

### 11. Linux status (0:40)
"The program loads and drops packets. Our timing equivalence test fails its bound at the 99th percentile and on the largest feature difference. We have not found the cause and we did not loosen the bound."

### 12 to 14. Limitations, next steps, references (0:40)
"Our data covers one attack family, models need recalibration on a new network, and the guard has not been shown to adapt. Next we finish the live test. Thank you."

## Likely questions

- **Why not One-Class SVM?** It matches or beats us at several operating points. Our contribution is the gateway design and the guard, not a better classifier.
- **Is it really zero-day?** It means unseen by the model, trained on benign traffic only. It is not a claim about unknown software exploits.
- **Does the guard adapt?** Not in any offline scenario we ran. It refused every update.
