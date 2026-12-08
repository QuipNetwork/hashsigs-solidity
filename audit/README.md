# Audit reports

This folder holds every audit report that covers the code in this repository. File names follow `audit-<subject>-<auditor>-<date>.pdf`.

| Report | Auditor | Date | Audited commit | Scope |
|---|---|---|---|---|
| [audit-quipwallet-xoredtwice-2025-05.pdf](audit-quipwallet-xoredtwice-2025-05.pdf) | xoredtwice (external) | 2025-05 | `e542347` | The `WOTSPlus` library. The report also covers the wallet contracts in ethereum-sdk at `c4c2e64`. |
| [audit-quip-network-oak-security-2026-09-24.pdf](audit-quip-network-oak-security-2026-09-24.pdf) | Oak Security (external) | 2026-09-24 | `90df8e9ba7` | The SHRINCS and SPHINCS+C verifiers, the hash suites and the WOTS+ libraries in `contracts/`. The report also covers ethereum-sdk at `800fa8d8d1` and quip-swap-solidity at `b6af8ff2cb`. |
| [audit-hashsigs-solidity-internal-2026-10-01.pdf](audit-hashsigs-solidity-internal-2026-10-01.pdf) | Quip Network (internal) | 2026-10-01 | See the report | SHRINCS audit report. |

The xoredtwice report carries no date. The date in its file name is the month of the latest commit that it audits. That commit is in ethereum-sdk, which was named `quip-solidity` at the time.
