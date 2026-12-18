# Release prep — safetx-gate v0.2.0

## Repo description (≤255 chars)
Offline policy gate for Safe multisig transactions: recompute SafeTxHash,
unpack MultiSend, flag delegatecalls/admin ops/unlimited approvals against
your allowlists. Zero-dep Python, cron/CI exit codes. No keys, no network.

## Topics
safe, multisig, gnosis-safe, ethereum, security, cli, python, web3,
treasury, eip-712

## Release notes v0.2.0
- SECURITY FIX: delegatecall exemption now requires a canonical Safe
  MultiSend/MultiSendCallOnly address (1.3.0/1.4.1 built in) or policy
  `multisend_contracts`; previously any contract exposing the multiSend
  selector audited clean under delegatecall. Canonical batches are also
  exempt from `allowed_targets` (inner calls still checked).
- Truncated fixed-arity calldata and dirty address-word padding flagged;
  plain native transfers checked against `allowed_recipients`;
  effectively-unlimited (≥2^128) approvals flagged, not just MAX_UINT256.
- Decodes Permit2 approve, EIP-2612 permit, ERC-721/1155 safe transfers;
  transferFrom from a third party noted.
- Strict policy validation (unknown keys / non-boolean flags / bad
  selectors = exit 2), safe_version parsing ("1.3"/"v1.3.0" correct,
  garbage = exit 2), uint256 overflow = exit 2 instead of a crash.
- Duplicate/competing nonce detection within a queue. 41 tests.

## Release notes v0.1.0
- Audit one Safe tx, a pending-queue page, or a Transaction Builder batch.
- Pure-Python Keccak-256; domain/message/SafeTxHash recomputation
  (Safe ≥1.3.0 and pre-1.3.0 domains), claimed-hash comparison.
- MultiSend unpacking with per-inner-call audit; delegatecall, Safe admin
  ops, threshold→1/lowered, unlimited approve, setApprovalForAll,
  gas-refund, nonce, Safe/chain mismatch checks.
- Policy file: target/selector/recipient allowlists, value caps,
  delegatecall allowlist, expected nonce, current threshold.
- Exit codes 0/3/2 for cron/CI; --json; 41 tests (v0.2.0).

## Checklist before publishing (owner steps)
- [x] Owner authorized publishing; crypto donation addresses embedded in
      README + .github/FUNDING.yml (USDC/USDT on Base, USDT on TRON).
- [x] Tests re-run (41 pass); examples/clean-transfer.json exit 0,
      examples/dangerous-queue.json exit 3.
- [x] AI assistance disclosed in README.
