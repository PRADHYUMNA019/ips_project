# Status of the 124 tracked items (2027-01-01)

IDs and wording of each task are in the external `IPS-Completion-Tracker.md`. The baseline there was commit e7f61b7. `Done` often means unit tests only; `Unverified` needs the VM or inputs that are not in the repository.

| Status | Items | Baseline (29 Dec) |
|---|---:|---:|
| Done | 32 | 24 |
| Partial | 53 | 42 |
| Failed | 7 | 12 |
| Open | 28 | 43 |
| Unverified | 4 | 3 |
| **Total** | **124** | **124** |

## E · Engineering foundation

| ID | Status | Note |
|---|---|---|
| E01 | Done | p20-complete; no p21-finish |
| E02 | Done |  |
| E03 | Done |  |
| E04 | Done | current tree only, not history |
| E05 | Done |  |
| E06 | Done |  |
| E07 | Done |  |
| E08 | Done |  |
| E09 | Done |  |
| E10 | Unverified | timestamp guard in ips_engine.c; not run on the VM, cause not proven |
| E11 | Partial | needs a long VM regression |
| E12 | Partial | new mock tests; BYPASS reuse gap fixed 2027-01-02 (mock only); FIN/RST, retransmitted SYN, concurrency untested |
| E13 | Partial |  |
| E14 | Partial |  |
| E15 | Partial | demo preflight added; engine failure paths partly tested |
| E16 | Done | executable bit restored; test passes |
| E17 | Done | lint, format, claim checks re-run 2027-01-01 |
| E18 | Partial | single sandbox run recorded; Python 3.14 VM and Windows not run |
| E19 | Unverified | processed dataset not available here |
| E20 | Partial |  |
| E21 | Partial |  |

## R · Research design and evidence

| ID | Status | Note |
|---|---|---|
| R01 | Partial |  |
| R02 | Partial | changes are dated in the pre-registrations |
| R03 | Partial | replay profiles are not in the repository |
| R04 | Partial | DATA_USE_LOG.md written; untouched captures do not exist yet |
| R05 | Partial |  |
| R06 | Partial | more searches, mostly abstracts |
| R07 | Partial | HorusEye, Rosetta, ADTCD titles and venues confirmed; Liu et al. DOI and Table I not checked |
| R08 | Partial | matrix in NOVELTY_VERDICT.md with unknown cells |
| R09 | Open | needs a licensed second family |
| R10 | Done | NOVELTY_VERDICT.md with refutation criteria |

## L · N1 local detection and transfer

| ID | Status | Note |
|---|---|---|
| L01 | Done |  |
| L02 | Done |  |
| L03 | Failed | 73.5-74 % recall |
| L04 | Done |  |
| L05 | Done |  |
| L06 | Partial | fresh C2 endpoint for the site study not registered |
| L07 | Done | front-loaded marked unsupported; training no longer stops |
| L08 | Partial | check_site_captures.py checks checkpoints, not device groups |
| L09 | Partial |  |
| L10 | Open | VM: run_items_1_2.sh |
| L11 | Open |  |
| L12 | Partial |  |
| L13 | Partial |  |
| L14 | Partial |  |
| L15 | Partial |  |
| L16 | Open | after L10 |
| L17 | Failed |  |
| L18 | Partial |  |
| L19 | Partial | qualification gate exists; no shadow-test state |
| L20 | Open |  |
| L21 | Done |  |
| L22 | Done |  |

## M · N3 receiver evidence

| ID | Status | Note |
|---|---|---|
| M01 | Done |  |
| M02 | Unverified | profiles file not in the repository |
| M03 | Done |  |
| M04 | Done | all passes, IDs, records, telemetry and profile hash required |
| M05 | Partial | duplicates, missing records, no server proof covered; reused tuples and late verdicts not |
| M06 | Open | VM: run_items_1_2.sh |
| M07 | Partial | tool ready, no data |
| M08 | Open |  |
| M09 | Partial | same IDs in both modes; order not randomised |
| M10 | Partial | kernel-to-verdict time only |
| M11 | Open |  |
| M12 | Partial | prevented share now computed; no data |
| M13 | Open |  |
| M14 | Partial | benign class counted; delay and bystanders not |
| M15 | Open |  |

## G · N2 drift and recovery

| ID | Status | Note |
|---|---|---|
| G01 | Done |  |
| G02 | Done |  |
| G03 | Partial | window outcomes now counted with reason; no model version |
| G04 | Partial |  |
| G05 | Open |  |
| G06 | Partial | plain ADWIN against the guard only |
| G07 | Partial |  |
| G08 | Failed |  |
| G09 | Partial | threshold rollback wired; model version and cached verdicts not |
| G10 | Open |  |
| G11 | Open |  |

## T · N4 intervention timing

| ID | Status | Note |
|---|---|---|
| T01 | Partial |  |
| T02 | Open | needs validation attack data |
| T03 | Open |  |
| T04 | Open | optional |
| T05 | Open | optional |
| T06 | Open | optional |
| T07 | Open | optional |

## V · Linux verification and resources

| ID | Status | Note |
|---|---|---|
| V01 | Done |  |
| V02 | Failed |  |
| V03 | Failed |  |
| V04 | Done |  |
| V05 | Done |  |
| V06 | Failed |  |
| V07 | Failed | L6 timed out under do-nothing XDP too |
| V08 | Partial |  |
| V09 | Partial |  |
| V10 | Partial | mock soak: 8 bytes per decision; adapter and guard logs now bounded; no long VM soak |
| V11 | Open |  |
| V12 | Open |  |
| V13 | Partial |  |
| V14 | Partial |  |

## S · Faster runs and demonstration

| ID | Status | Note |
|---|---|---|
| S01 | Done |  |
| S02 | Partial |  |
| S03 | Partial |  |
| S04 | Partial |  |
| S05 | Partial |  |
| S06 | Done | demo_live.py --preflight; not yet run on the VM |
| S07 | Unverified | VM |

## P · Papers, handoff and viva

| ID | Status | Note |
|---|---|---|
| P01 | Partial | REPRODUCE_CURRENT.md added; not tried on a fresh machine |
| P02 | Partial | main stale statements corrected; older files marked or left |
| P03 | Done |  |
| P04 | Partial | receiver results missing |
| P05 | Partial |  |
| P06 | Open | after VM results |
| P07 | Partial |  |
| P08 | Partial | disclosure draft needs the authors |
| P09 | Done | VIVA_PREP.md, 60 questions plus graphs and failures |
| P10 | Done | SUBMISSION_CHECKLIST.md; human approvals unchecked |
| P11 | Open | last step |

## X · Optional

| ID | Status | Note |
|---|---|---|
| X01 | Open |  |
| X02 | Open |  |
| X03 | Open |  |
| X04 | Open |  |
| X05 | Partial | scope stated in LIMITATIONS.md |
| X06 | Open |  |
