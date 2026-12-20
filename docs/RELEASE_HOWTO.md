# Release & Safe Merge How-To (`docs/RELEASE_HOWTO.md`)

> **Branch Policy (Rule R1)**: Prompt 13 never merges to `main`. Annotated candidate tag **`v0.9-p13-candidate`** marks the final pre-VM state on `p13-complete`. Merge to `main` **only after** Ubuntu VM runs (`scripts/vm_after_pull.sh` + `scripts/run_all_experiments.sh`) and guide sign-off (`docs/SCOPE_CHANGE_MEMO.md`) exist.

## 1. Push Candidate Branch & Tag (Once Host TLS Trust Is Restored)

```bash
git checkout p13-complete
git push -u origin p13-complete
git push origin v0.9-p13-candidate
```

## 2. After VM Results & Guide Sign-Off (User Only)

```bash
# 1. Verify working tree is clean and all audits/tests pass
python -m pytest -q
python audit/check_claims.py
python audit/check_rtm.py
python audit/check_paper_claims.py

# 2. Fast-forward or no-ff merge to main
git checkout main
git pull origin main
git merge --no-ff p13-complete -m "Merge p13-complete (verified Linux VM results + guide sign-off)"
git tag -a v1.0-final -m "Final MCA Team 42 submission"
git push origin main v1.0-final
```
