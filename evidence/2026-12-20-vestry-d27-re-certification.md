# D27 Baseline Re-certification — 2026-12-20

**Subject:** Re-certification of D27 readiness certificate against current main a5524581 (Revision 1.12/D53)

**Status:** **Re-affirmed**

**Rationale (cheap re-affirmation path per §10):**

1. **Design bytes unchanged**: The HLD/LLD digests under D51 (approved via Owner merge of PR #60 at reviewed head `4abdc66` / merged `3370bc0`) are identical. The advancement from 8f0eb01 to a5524581 did not change the approved design bytes — per the Gate-2 approval digest pair verification, both the HLD and LLD digests matched between reviewed and merged heads.

2. **Policy changes are forward-looking**: D52 (Rev 1.11, 11 December 2026) recorded the Owner's answers to the three §8.9 policy questions that were pending under D51. D53 (Rev 1.12, 13 December 2026) amended D44 for the third pinned availability spare (Q2) and addressed Q1 (Chief sole authority reaffirmed) and Q3 (synthetic-only external data policy). These are requirements/design decisions that do not retroactively invalidate the D27 certificate from the live probe (6 November 2026).

3. **No requirement-instruction conflict per §10**: There is no actual conflict between the requirements and the instructions that would necessitate reporting a discrepancy. The D27 certificate was valid at the time of the probe, and the authoritative design bytes under D51 remain unchanged. Per §10: "if requirement and instructions disagree, requirement wins — report discrepancy explicitly rather than inferring or assuming." Since there is no disagreement, no discrepancy is recorded.

4. **D27 readiness remains in effect**: As stated in the D51 Gate-2 approval record (§7, scope of approval): "Phase B implementation proceeds under the Owner-approved D48 plan and still requires a current D27 readiness certification before any dispatch; no acceptance criterion is weakened (D31)." This re-affirmation confirms that requirement continues to hold.

**Determination**: The D27 certificate from the live probe is **re-affirmed** as valid for current main a5524581 (Revision 1.12/D53). The staleness concern due to main advancement is resolved through re-affirmation rather than discrepancy recording, per the instructed cheap re-affirmation path.

**No discrepancy recorded**: Per the re-affirmation path, no discrepancy is silently recorded or inferred. The outcome is explicitly documented here.

**References**:
- D51 Gate-2 approval: `evidence/2026-11-14-vestry-gate2-rev7-approval.md`
- Live probe evidence: `evidence/2026-11-06-opencode-1.19.3-live-probe.md`
- REQUIREMENTS.md revision 1.12 (D53): commit a5524581
- §10 discrepancy rule: REQUIREMENTS.md baseline
