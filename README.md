# safetx-gate

Offline policy gate for **Safe multisig transactions, before you sign**.
Zero dependencies, no network, no keys: it never signs or broadcasts.

The February 2025 Bybit loss (~401,000 ETH) was signers approving what a
compromised UI showed as a routine transfer; the payload was a
`delegatecall` that replaced the Safe's implementation. Free one-off web
verifiers now exist (Safe{Wallet} Shield in-app, QuillAudits Multisig
Inspector, web3wagmi Safe verifier — checked 2026-12-18), and hosted
queue monitoring sells for $29–49/mo (Chainitor), with at least one
x402 API charging $0.002/call (USDC on Base) just to recompute a
SafeTxHash. What those don't give a signer team is a **scriptable,
policy-driven gate**: your allowlists and caps in a file, run over the
whole pending queue in cron/CI, exit code 3 when anything shows up that
the team never agreed to sign. That is this tool.

## What it checks

- **Hash recomputation** — domain / message / SafeTxHash from the raw
  fields (pure-Python Keccak-256; Safe ≥1.3.0 chainId domain and pre-1.3.0
  handled), compared against any claimed `safeTxHash`. Compare the three
  hashes with your hardware-wallet screen.
- **Delegatecall** → critical unless the target is a canonical Safe
  MultiSend/MultiSendCallOnly deployment (1.3.0/1.4.1 deterministic
  addresses built in), a policy `multisend_contracts` entry, or your
  explicit allowlist. The `multiSend` selector alone proves nothing —
  any contract can expose it — so a delegatecall to an unverified
  contract carrying that selector is critical too (v0.2.0; earlier
  versions exempted it). Inner MultiSend entries are unpacked (packed
  format, nesting capped) and audited individually, so a batch can't
  hide an unlimited approval or an inner delegatecall.
- **Safe admin ops** — add/remove/swap owner, changeThreshold (with
  threshold→1 and threshold-lowered detection vs your current threshold),
  enable/disable module, setGuard, setFallbackHandler, approveHash,
  nested execTransaction → critical unless policy allows admin ops.
- **Approvals** — unlimited or effectively-unlimited (≥2^128) `approve` /
  `increaseAllowance`, Permit2 `approve`, EIP-2612 `permit` granting from
  the Safe, `setApprovalForAll(true)`. NFT `safeTransferFrom` /
  `safeBatchTransferFrom` recipients are checked like ERC-20 ones.
- **Malformed calldata** — truncated fixed-arity calls (a bare `approve`
  selector no longer audits clean) and dirty address-word padding.
- **Policy** — allowed/denied targets, allowed selectors (hex or
  `transfer(address,uint256)` form), allowed recipients, native value cap
  (per call and per batch), expected nonce / stale / future-nonce gap,
  Safe-address and chainId mismatch (lookalike-Safe check), plain native
  transfers checked against `allowed_recipients` too, duplicate/competing
  nonces within a queue. Policy files are strict: unknown keys, non-boolean
  flags, or malformed selectors are input errors (exit 2), never silently
  ignored restrictions.
- **Gas-refund fields** nonzero (executor paid from the Safe), zero
  target/recipient, unknown selectors, malformed calldata.

Input shapes: one Safe Transaction Service object, a list, a queue page
`{"results": [...]}`, or a Transaction Builder `{"transactions": [...]}`.

## Usage

```bash
python3 safetx_gate.py examples/clean-transfer.json --policy examples/policy.json
echo $?   # 0 ok · 3 findings at/above --fail-on (default high) · 2 bad input
python3 safetx_gate.py examples/dangerous-queue.json --policy examples/policy.json
cat queue.json | python3 safetx_gate.py --json --fail-on medium
python3 -m unittest discover -s tests   # 41 tests
```

Policy file (all fields optional): `safe_address`, `chain_id`,
`safe_version`, `expected_nonce`, `max_nonce_gap`, `current_threshold`,
`allowed_targets`, `denied_targets`, `delegatecall_allowlist`,
`multisend_contracts` (extra trusted MultiSend deployments),
`allowed_selectors`, `allowed_recipients`, `max_value_wei`,
`allow_admin_ops`, `require_zero_gas_refund` (default true).

## Monetization / 变现路径

Crypto-only path:

1. Open-source release + crypto donations (addresses below).
2. Hosted queue watch: poll a customer's Safe pending queue, run this
   gate with their policy, alert all signers out-of-band; charge per Safe
   per month in USDC (comparable hosted monitoring is $29–49/mo), or
   per-check via x402 for agent co-signers (a hash-only API already
   charges $0.002/call).
3. One-off signer-policy setup/audit for DAO treasuries, paid in USDC.

## Limitations / 局限

- Offline and static: no simulation, no on-chain state (owner list,
  module/guard status, token decimals/balances, contract verification or
  age). A clean verdict means "matches policy and decodes as shown", not
  "safe". Always match hashes on the hardware wallet and simulate
  high-value transactions.
- Decodes a fixed selector set (ERC-20, approval-for-all, Permit2 approve,
  EIP-2612 permit, ERC-721/1155 transfers, MultiSend, Safe admin).
  Anything else is reported as unknown, not guessed. Canonical MultiSend
  addresses are the deterministic deployments; a chain with a custom
  deployment needs `multisend_contracts` in policy or its batches will
  (safely) read as unknown delegatecalls.
- Hash recomputation assumes the Safe version you tell it (default
  1.3.0+ domain); wrong version ⇒ hash mismatch false alarm, by design
  visible rather than silent.
- AI-assisted code, disclosed. Review before trusting it with a treasury.

---

## 中文说明

离线 Safe 多签预签策略门：零依赖、不联网、不碰私钥、永不签名/广播。
2025 年 2 月 Bybit 损失就是签名者在被攻破的 UI 上签了 delegatecall。
免费网页验证器和 $29–49/月的托管监控已有竞品；本工具差异化是
**可脚本化 + 团队自己的策略文件**（目标/选择器/收款方白名单、金额上限、
nonce、链与 Safe 地址核对），对整个待签队列跑 cron/CI，命中即退出码 3。
重算 domain/message/SafeTxHash 与硬件钱包屏幕比对；拆 MultiSend 批次
逐条审计；拦未知 delegatecall（v0.2.0 起 multiSend 选择器本身不再豁免，
须官方 MultiSend 地址或策略声明，防选择器仿冒绕过）、改 owner/降阈值/
开 module/换 guard、无限/近无限 approve、Permit2/EIP-2612 permit、
截断 calldata、gas 退款字段非零、hash 与字段不一致、队列内重复 nonce 等。

变现（仅加密货币）：开源+加密捐赠（地址见下）→ USDC 按 Safe
托管队列监控/告警（或 x402 按次给 agent 共签）→ DAO 金库一次性策略审计。

局限：离线静态检查，不模拟执行、不查链上状态；只解码固定选择器集，
未知调用如实报 unknown；Safe 版本填错会报 hash 不一致（宁可误报不静默）。
AI 辅助代码，已披露。

## Support / Donations 捐赠支持

If this tool saved you time or money, a crypto tip is welcome — it
funds further maintenance. / 如果这个工具帮你省了时间或钱，欢迎加密
货币打赏，支持后续维护。

- **USDC / USDT on Base** (EVM): `0xA1F1941506de0ba53f35EEF613EEB40AB5a38CAf`
- **USDT on TRON (TRC-20)**: `TDu5so5PQ1myMa8BCm77onFMkUWFXh3ie2`

Please double-check the chain before sending — funds sent on the
wrong chain may be unrecoverable. / 发送前请核对链，错链转账可能
无法找回。

## License

MIT
