#!/usr/bin/env python3
"""Offline policy gate for Safe (multisig) transactions, before you sign.

Reads a proposed Safe transaction (Safe Transaction Service JSON, a list of
them, a {"results": [...]} queue page, or a Transaction Builder batch) and
audits it locally: recomputes the SafeTxHash, unpacks MultiSend batches,
decodes ERC-20 / Safe-admin calldata, and checks everything against an
optional policy file (allowed targets/selectors, value cap, nonce, chain,
no-admin-ops, delegatecall allowlist). Zero dependencies, no network, no
keys -- it never signs or broadcasts anything.

Why: the February 2025 Bybit loss was signers approving what a compromised
UI showed as routine; the payload was a delegatecall that replaced the
Safe's implementation. Web verifiers exist, but they are one-transaction
pages. This is the scriptable version: run it in cron/CI over the whole
pending queue, with *your* policy, and fail the job (exit 3) on anything
your team never agreed to sign.

Exit codes: 0 = nothing at/above --fail-on (default high),
3 = findings at/above --fail-on, 2 = unreadable input/policy.
AI-assisted code, disclosed; verify hashes against your hardware wallet.
"""
import argparse
import json
import re
import sys

__version__ = "0.2.0"

# ---------------- Keccak-256 (pure python; hashlib.sha3_256 is NOT keccak) --
_RC = [0x0000000000000001,0x0000000000008082,0x800000000000808a,0x8000000080008000,
       0x000000000000808b,0x0000000080000001,0x8000000080008081,0x8000000000008009,
       0x000000000000008a,0x0000000000000088,0x0000000080008009,0x000000008000000a,
       0x000000008000808b,0x800000000000008b,0x8000000000008089,0x8000000000008003,
       0x8000000000008002,0x8000000000000080,0x000000000000800a,0x800000008000000a,
       0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]
_RHO = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]
_MASK = (1 << 64) - 1

def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _MASK if n else x

def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0)
    padded.append(0x80)
    s = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            s[i] ^= int.from_bytes(block[i*8:(i+1)*8], "little")
        for rc in _RC:
            c = [s[x] ^ s[x+5] ^ s[x+10] ^ s[x+15] ^ s[x+20] for x in range(5)]
            d = [c[(x-1) % 5] ^ _rol(c[(x+1) % 5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5):
                    s[x+5*y] ^= d[x]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    b[y + 5*((2*x + 3*y) % 5)] = _rol(s[x+5*y], _RHO[x][y])
            for x in range(5):
                for y in range(5):
                    s[x+5*y] = b[x+5*y] ^ ((~b[(x+1) % 5 + 5*y]) & b[(x+2) % 5 + 5*y]) & _MASK
            s[0] ^= rc
    return b"".join(s[i].to_bytes(8, "little") for i in range(4))

def selector(sig: str) -> str:
    return "0x" + keccak256(sig.encode()).hex()[:8]

# ---------------- helpers ---------------------------------------------------
ZERO = "0x" + "0" * 40
MAX_UINT256 = (1 << 256) - 1
# An allowance this large can never be spent down; treat as unlimited even
# when it is not exactly MAX_UINT256 (drainers use 2**255 etc.).
EFFECTIVELY_UNLIMITED = 1 << 128
# Canonical Safe MultiSend / MultiSendCallOnly deployments (deterministic
# addresses, same on most chains; verified against Safe deployment docs
# 2026-12-18). A delegatecall is only exempt from DELEGATECALL_UNKNOWN when
# the target is one of these or listed in policy multisend_contracts --
# the multiSend selector alone proves nothing: any contract can expose it
# and run arbitrary code in the Safe's storage context.
CANONICAL_MULTISEND = {
    "0xa238cbeb142c10ef7ad8442c6d1f9e89e07e7761",  # MultiSend 1.3.0
    "0x40a2accbd92bca938b02010e17a5b8929b49130d",  # MultiSendCallOnly 1.3.0
    "0x998739bfdaadde7c933b942a68053933098f9eda",  # MultiSend 1.3.0 (singleton factory)
    "0xa1dabef33b3b82c7814b6d82a79e50f4ac44102b",  # MultiSendCallOnly 1.3.0 (singleton factory)
    "0x38869bf66a61cf6bdb996a6ae40d5853fd43b526",  # MultiSend 1.4.1
    "0x9641d764fc13c8b624c04430c7356c1c7c8102e2",  # MultiSendCallOnly 1.4.1
}
PERMIT2 = "0x000000000022d473030f116ddee9f6b43ac78ba3"
SEV = {"low": 1, "medium": 2, "high": 3, "critical": 4}

class InputError(Exception):
    pass

def norm_addr(v, field="address"):
    if not isinstance(v, str) or not re.fullmatch(r"0[xX][0-9a-fA-F]{40}", v.strip()):
        raise InputError(f"{field}: not an EVM address: {v!r}")
    return "0x" + v.strip()[2:].lower()

def parse_int(v, field, max_value=None):
    if isinstance(v, bool):
        raise InputError(f"{field}: boolean is not an integer")
    if isinstance(v, int):
        n = v
    elif isinstance(v, str):
        t = v.strip()
        try:
            n = int(t, 16) if t.lower().startswith("0x") else int(t, 10)
        except ValueError:
            raise InputError(f"{field}: not an integer: {v!r}")
    else:
        raise InputError(f"{field}: not an integer: {v!r}")
    if n < 0:
        raise InputError(f"{field}: negative")
    if max_value is not None and n > max_value:
        raise InputError(f"{field}: exceeds uint256")
    return n

def parse_version(v):
    """'1.3', 'v1.3.0' -> (1,3,0). Anything else is an input error, not a crash
    and never silently the pre-1.3.0 domain."""
    t = str(v).strip().lstrip("vV")
    parts = t.split(".")
    if not 1 <= len(parts) <= 3 or not all(x.isdigit() for x in parts):
        raise InputError(f"safe_version: not a version: {v!r}")
    return tuple(int(x) for x in parts) + (0,) * (3 - len(parts))

def parse_data(v, field="data"):
    if v is None:
        return b""
    if not isinstance(v, str):
        raise InputError(f"{field}: not a hex string")
    t = v.strip().lower()
    if t in ("", "0x"):
        return b""
    if not re.fullmatch(r"0x([0-9a-f]{2})+", t):
        raise InputError(f"{field}: malformed hex")
    return bytes.fromhex(t[2:])

def word(data, i):
    """32-byte ABI word i (after selector), or None if truncated."""
    off = 4 + 32 * i
    if len(data) < off + 32:
        return None
    return data[off:off + 32]

def word_addr(data, i):
    w = word(data, i)
    return "0x" + w[-20:].hex() if w else None

def word_int(data, i):
    w = word(data, i)
    return int.from_bytes(w, "big") if w else None

def abi_word_addr(a):
    return b"\x00" * 12 + bytes.fromhex(a[2:])

def abi_word_int(n):
    if not 0 <= n <= MAX_UINT256:
        raise InputError(f"value out of uint256 range: {n}")
    return n.to_bytes(32, "big")

# ---------------- SafeTxHash ------------------------------------------------
DOMAIN_TYPEHASH_NEW = keccak256(b"EIP712Domain(uint256 chainId,address verifyingContract)")
DOMAIN_TYPEHASH_OLD = keccak256(b"EIP712Domain(address verifyingContract)")
SAFE_TX_TYPEHASH = keccak256(
    b"SafeTx(address to,uint256 value,bytes data,uint8 operation,"
    b"uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,"
    b"address refundReceiver,uint256 nonce)")

def safe_tx_hash(tx, safe_addr, chain_id, version="1.3.0"):
    """Recompute domain/message/SafeTx hashes. Safe <1.3.0 domains omit chainId."""
    if parse_version(version) >= (1, 3, 0):
        if chain_id is None:
            raise InputError("chain_id required for Safe >= 1.3.0 hash")
        domain = keccak256(DOMAIN_TYPEHASH_NEW + abi_word_int(chain_id)
                           + abi_word_addr(safe_addr))
    else:
        domain = keccak256(DOMAIN_TYPEHASH_OLD + abi_word_addr(safe_addr))
    struct = keccak256(
        SAFE_TX_TYPEHASH + abi_word_addr(tx["to"]) + abi_word_int(tx["value"])
        + keccak256(tx["data"]) + abi_word_int(tx["operation"])
        + abi_word_int(tx["safeTxGas"]) + abi_word_int(tx["baseGas"])
        + abi_word_int(tx["gasPrice"]) + abi_word_addr(tx["gasToken"])
        + abi_word_addr(tx["refundReceiver"]) + abi_word_int(tx["nonce"]))
    return {
        "domain_hash": "0x" + domain.hex(),
        "message_hash": "0x" + struct.hex(),
        "safe_tx_hash": "0x" + keccak256(b"\x19\x01" + domain + struct).hex(),
    }

# ---------------- calldata decoding -----------------------------------------
# signature -> (kind, human label). Kinds drive severity in audit_call().
SIGS = {
    "transfer(address,uint256)": ("erc20_transfer", "ERC-20 transfer"),
    "approve(address,uint256)": ("erc20_approve", "ERC-20 approve"),
    "transferFrom(address,address,uint256)": ("erc20_transfer_from", "ERC-20 transferFrom"),
    "increaseAllowance(address,uint256)": ("erc20_approve", "ERC-20 increaseAllowance"),
    "setApprovalForAll(address,bool)": ("approval_for_all", "setApprovalForAll"),
    "multiSend(bytes)": ("multisend", "MultiSend batch"),
    "addOwnerWithThreshold(address,uint256)": ("admin", "add owner + set threshold"),
    "removeOwner(address,address,uint256)": ("admin", "remove owner + set threshold"),
    "swapOwner(address,address,address)": ("admin", "swap owner"),
    "changeThreshold(uint256)": ("admin", "change threshold"),
    "enableModule(address)": ("admin", "enable module (can spend without owners)"),
    "disableModule(address,address)": ("admin", "disable module"),
    "setGuard(address)": ("admin", "set transaction guard"),
    "setFallbackHandler(address)": ("admin", "set fallback handler"),
    "approveHash(bytes32)": ("admin", "approveHash (pre-approve a SafeTx)"),
    "signMessage(bytes)": ("sign_message", "signMessage (Safe message signing)"),
    "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)":
        ("permit", "EIP-2612 permit (grants allowance by signature)"),
    "approve(address,address,uint160,uint48)":
        ("permit2_approve", "Permit2 approve"),
    "safeTransferFrom(address,address,uint256)":
        ("nft_transfer", "ERC-721 safeTransferFrom"),
    "safeTransferFrom(address,address,uint256,bytes)":
        ("nft_transfer", "ERC-721 safeTransferFrom"),
    "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)":
        ("nft_transfer", "ERC-1155 safeBatchTransferFrom"),
    "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)":
        ("admin", "nested execTransaction"),
}
SELECTORS = {selector(sig): (sig, kind, label) for sig, (kind, label) in SIGS.items()}
# Fixed-arity signatures: fewer ABI words than this is malformed calldata.
# A bare approve/transfer/setApprovalForAll selector must not audit clean.
MIN_WORDS = {
    "transfer(address,uint256)": 2, "approve(address,uint256)": 2,
    "transferFrom(address,address,uint256)": 3,
    "increaseAllowance(address,uint256)": 2, "setApprovalForAll(address,bool)": 2,
    "addOwnerWithThreshold(address,uint256)": 2,
    "removeOwner(address,address,uint256)": 3, "swapOwner(address,address,address)": 3,
    "changeThreshold(uint256)": 1, "enableModule(address)": 1,
    "disableModule(address,address)": 2, "setGuard(address)": 1,
    "setFallbackHandler(address)": 1, "approveHash(bytes32)": 1,
    "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)": 7,
    "approve(address,address,uint160,uint48)": 4,
    "safeTransferFrom(address,address,uint256)": 3,
    "safeTransferFrom(address,address,uint256,bytes)": 4,
    "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)": 5,
    "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)": 10,
}
# ABI words that must be clean addresses (12 zero bytes + 20-byte address).
ADDR_WORDS = {
    "transfer(address,uint256)": [0], "approve(address,uint256)": [0],
    "transferFrom(address,address,uint256)": [0, 1],
    "increaseAllowance(address,uint256)": [0], "setApprovalForAll(address,bool)": [0],
    "addOwnerWithThreshold(address,uint256)": [0],
    "removeOwner(address,address,uint256)": [0, 1],
    "swapOwner(address,address,address)": [0, 1, 2],
    "enableModule(address)": [0], "disableModule(address,address)": [0, 1],
    "setGuard(address)": [0], "setFallbackHandler(address)": [0],
    "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)": [0, 1],
    "approve(address,address,uint160,uint48)": [0, 1],
    "safeTransferFrom(address,address,uint256)": [0, 1],
    "safeTransferFrom(address,address,uint256,bytes)": [0, 1],
    "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)": [0, 1],
}

def unpack_multisend(data):
    """multiSend(bytes): packed [op:1][to:20][value:32][len:32][data] entries."""
    # ABI: selector + offset word + length word + payload
    if len(data) < 4 + 64:
        raise InputError("multiSend calldata truncated")
    offset = word_int(data, 0)
    start = 4 + offset
    if offset is None or start + 32 > len(data):
        raise InputError("multiSend offset out of range")
    length = int.from_bytes(data[start:start + 32], "big")
    payload = data[start + 32:start + 32 + length]
    if len(payload) < length:
        raise InputError("multiSend payload truncated")
    calls, i = [], 0
    while i < len(payload):
        if i + 85 > len(payload):
            raise InputError("multiSend entry truncated")
        op = payload[i]
        to = "0x" + payload[i+1:i+21].hex()
        value = int.from_bytes(payload[i+21:i+53], "big")
        dlen = int.from_bytes(payload[i+53:i+85], "big")
        inner = payload[i+85:i+85+dlen]
        if len(inner) < dlen:
            raise InputError("multiSend inner data truncated")
        calls.append({"to": to, "value": value, "data": inner, "operation": op})
        i += 85 + dlen
    return calls

def describe_call(call):
    data = call["data"]
    if not data:
        return {"selector": None, "function": None,
                "summary": f"native transfer of {call['value']} wei to {call['to']}"}
    sel = "0x" + data[:4].hex() if len(data) >= 4 else "0x" + data.hex()
    info = SELECTORS.get(sel)
    if not info:
        return {"selector": sel, "function": None,
                "summary": f"unknown selector {sel} on {call['to']} ({len(data)} bytes)"}
    sig, kind, label = info
    extra = ""
    if kind == "erc20_transfer":
        extra = f" {word_int(data,1)} raw units to {word_addr(data,0)}"
    elif kind == "erc20_approve":
        amt = word_int(data, 1)
        extra = f" spender {word_addr(data,0)} amount " + \
                ("UNLIMITED" if amt == MAX_UINT256 else str(amt))
    elif kind == "approval_for_all":
        extra = f" operator {word_addr(data,0)} approved={bool(word_int(data,1))}"
    elif sig.startswith("changeThreshold"):
        extra = f" new threshold {word_int(data,0)}"
    elif sig.startswith("addOwnerWithThreshold"):
        extra = f" owner {word_addr(data,0)} threshold {word_int(data,1)}"
    elif sig.startswith("enableModule"):
        extra = f" module {word_addr(data,0)}"
    elif kind == "permit":
        amt = word_int(data, 2)
        extra = (f" owner {word_addr(data,0)} spender {word_addr(data,1)} amount "
                 + ("UNLIMITED" if amt is not None and amt >= EFFECTIVELY_UNLIMITED
                    else str(amt)) + f" deadline {word_int(data,3)}")
    elif kind == "permit2_approve":
        amt = word_int(data, 2)
        extra = (f" token {word_addr(data,0)} spender {word_addr(data,1)} amount "
                 + ("UNLIMITED" if amt is not None and amt >= EFFECTIVELY_UNLIMITED
                    else str(amt)) + f" expiration {word_int(data,3)}")
    elif kind == "nft_transfer":
        extra = f" from {word_addr(data,0)} to {word_addr(data,1)}"
    return {"selector": sel, "function": sig, "summary": label + extra}

# ---------------- policy + audit --------------------------------------------
POLICY_KEYS = {"safe_address", "chain_id", "safe_version", "expected_nonce",
               "max_nonce_gap", "current_threshold", "allowed_targets",
               "denied_targets", "delegatecall_allowlist", "multisend_contracts",
               "allowed_selectors", "allowed_recipients", "max_value_wei",
               "allow_admin_ops", "require_zero_gas_refund"}

def load_policy(raw):
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise InputError("policy must be a JSON object")
    unknown = set(raw) - POLICY_KEYS
    if unknown:
        # A typo'd key (allowed_target) must not silently drop a restriction.
        raise InputError(f"policy: unknown key(s) {sorted(unknown)}")
    p = dict(raw)
    for k in ("allow_admin_ops", "require_zero_gas_refund"):
        if p.get(k) is not None and not isinstance(p[k], bool):
            raise InputError(f"policy {k} must be true/false")
    if p.get("safe_version") is not None:
        p["safe_version"] = ".".join(str(x) for x in parse_version(p["safe_version"]))
    for k in ("safe_address",):
        if p.get(k):
            p[k] = norm_addr(p[k], k)
    for k in ("allowed_targets", "denied_targets", "delegatecall_allowlist",
              "multisend_contracts", "allowed_recipients"):
        if p.get(k) is not None:
            if not isinstance(p[k], list):
                raise InputError(f"policy {k} must be a list")
            p[k] = [norm_addr(x, k) for x in p[k]]
    if p.get("allowed_selectors") is not None:
        sels = []
        for x in p["allowed_selectors"]:
            if not isinstance(x, str):
                raise InputError("policy allowed_selectors entries must be strings")
            x = x.strip()
            if "(" in x:
                sels.append(selector(x))
            elif re.fullmatch(r"0[xX][0-9a-fA-F]{8}", x):
                sels.append(x.lower())
            else:
                raise InputError(f"policy allowed_selectors: bad entry {x!r}")
        p["allowed_selectors"] = sels
    for k in ("chain_id", "expected_nonce", "current_threshold", "max_nonce_gap"):
        if p.get(k) is not None:
            p[k] = parse_int(p[k], f"policy {k}", MAX_UINT256)
    if p.get("max_value_wei") is not None:
        p["max_value_wei"] = parse_int(p["max_value_wei"], "policy max_value_wei",
                                       MAX_UINT256)
    return p

def finding(sev, code, msg, where):
    return {"severity": sev, "code": code, "message": msg, "where": where}

def audit_call(call, policy, where, safe_addr, findings, depth=0):
    """Audit one call (top-level or MultiSend inner). Appends findings."""
    to, value, data, op = call["to"], call["value"], call["data"], call["operation"]
    desc = describe_call(call)
    sel = desc["selector"]
    kind = SELECTORS[sel][1] if sel in SELECTORS else None

    if op not in (0, 1):
        findings.append(finding("critical", "BAD_OPERATION",
                                f"operation {op} is neither CALL(0) nor DELEGATECALL(1)", where))
    trusted_multisend = kind == "multisend" and (
        to in CANONICAL_MULTISEND or to in (policy.get("multisend_contracts") or []))
    if op == 1 and not trusted_multisend:
        allow = policy.get("delegatecall_allowlist") or []
        if to in allow:
            findings.append(finding("medium", "DELEGATECALL_ALLOWLISTED",
                f"delegatecall to allowlisted {to}: still full write access to Safe storage", where))
        else:
            spoof = (" It carries the multiSend selector, but the target is not a "
                     "canonical/policy MultiSend contract, so the selector proves "
                     "nothing." if kind == "multisend" else "")
            findings.append(finding("critical", "DELEGATECALL_UNKNOWN",
                f"delegatecall to {to} ({desc['summary']}): target code runs with full "
                "write access to Safe storage (owners/threshold/implementation). "
                "This is the Bybit-loss shape; refuse unless independently verified."
                + spoof, where))
    if to == ZERO:
        findings.append(finding("critical", "ZERO_TARGET", "call target is the zero address", where))
    if policy.get("denied_targets") and to in policy["denied_targets"]:
        findings.append(finding("critical", "DENIED_TARGET", f"target {to} is policy-denied", where))
    if policy.get("allowed_targets") is not None and to not in policy["allowed_targets"] \
            and not (safe_addr and to == safe_addr) and not trusted_multisend:
        findings.append(finding("high", "TARGET_NOT_ALLOWED",
                                f"target {to} not in policy allowed_targets", where))
    if policy.get("allowed_selectors") is not None and data:
        if sel not in policy["allowed_selectors"]:
            findings.append(finding("high", "SELECTOR_NOT_ALLOWED",
                                    f"selector {sel} ({desc['function'] or 'unknown'}) "
                                    "not in policy allowed_selectors", where))
    if policy.get("max_value_wei") is not None and value > policy["max_value_wei"]:
        findings.append(finding("high", "VALUE_OVER_POLICY",
                                f"value {value} wei exceeds policy cap {policy['max_value_wei']}", where))

    sig = desc["function"]
    if sig in MIN_WORDS and len(data) < 4 + 32 * MIN_WORDS[sig]:
        findings.append(finding("high", "TRUNCATED_CALLDATA",
            f"{sig} needs {MIN_WORDS[sig]} ABI words, calldata has "
            f"{max(0, (len(data) - 4) // 32)}: malformed call, do not sign blind", where))
    for wi in ADDR_WORDS.get(sig, []):
        w = word(data, wi)
        if w is not None and w[:12] != b"\x00" * 12:
            findings.append(finding("high", "DIRTY_ADDRESS_WORD",
                f"address word {wi} of {sig} has nonzero padding: decoders that "
                "mask vs reject disagree on the address shown vs executed", where))
    if not data and value > 0 and policy.get("allowed_recipients") is not None \
            and to not in policy["allowed_recipients"]:
        findings.append(finding("high", "RECIPIENT_NOT_ALLOWED",
            f"native transfer recipient {to} not in policy allowed_recipients", where))

    if kind == "multisend":
        if op == 0 and trusted_multisend:
            findings.append(finding("medium", "MULTISEND_VIA_CALL",
                "multiSend via CALL, not delegatecall: the batch would run in the "
                "MultiSend contract's context, not the Safe's (inner calls still "
                "audited below)", where))
        elif op == 0 and not trusted_multisend:
            findings.append(finding("medium", "MULTISEND_UNVERIFIED_TARGET",
                f"multiSend-shaped calldata to unverified {to}: inner calls audited "
                "as shown, but this contract need not execute them that way", where))
        if depth >= 3:
            findings.append(finding("critical", "MULTISEND_TOO_DEEP",
                                    "nested MultiSend deeper than 3 levels", where))
            return desc
        try:
            inners = unpack_multisend(data)
        except InputError as e:
            findings.append(finding("critical", "MULTISEND_MALFORMED", str(e), where))
            return desc
        if not inners:
            findings.append(finding("medium", "MULTISEND_EMPTY", "MultiSend batch is empty", where))
        total = sum(c["value"] for c in inners)
        if policy.get("max_value_wei") is not None and total > policy["max_value_wei"]:
            findings.append(finding("high", "BATCH_VALUE_OVER_POLICY",
                                    f"batch native total {total} wei exceeds policy cap", where))
        for idx, inner in enumerate(inners):
            audit_call(inner, policy, f"{where}.multisend[{idx}]", safe_addr,
                       findings, depth + 1)
        desc["inner_calls"] = len(inners)
        return desc

    if kind == "admin":
        sev = "critical" if not policy.get("allow_admin_ops") else "high"
        findings.append(finding(sev, "SAFE_ADMIN_OP",
                                f"Safe admin operation: {desc['summary']}", where))
        sig = desc["function"] or ""
        cur = policy.get("current_threshold")
        new_t = None
        if sig.startswith("changeThreshold"):
            new_t = word_int(data, 0)
        elif sig.startswith(("addOwnerWithThreshold", "removeOwner")):
            new_t = word_int(data, 1 if sig.startswith("addOwner") else 2)
        if new_t is not None and new_t == 1:
            findings.append(finding("critical", "THRESHOLD_TO_ONE",
                                    "threshold becomes 1: any single owner can drain the Safe", where))
        elif new_t is not None and cur is not None and new_t < cur:
            findings.append(finding("high", "THRESHOLD_LOWERED",
                                    f"threshold {cur} -> {new_t}", where))
    elif safe_addr and to == safe_addr and data:
        findings.append(finding("high", "SELF_CALL_UNKNOWN",
                                f"call to the Safe itself with unrecognised calldata: {desc['summary']}", where))
    elif kind == "erc20_approve":
        amt, spender = word_int(data, 1), word_addr(data, 0)
        if amt is not None and amt >= EFFECTIVELY_UNLIMITED:
            findings.append(finding("high", "UNLIMITED_APPROVE",
                f"unlimited approval ({amt}) to {spender} on token {to}", where))
        elif amt:
            findings.append(finding("medium", "APPROVE",
                                    f"approval of {amt} raw units to {spender} on token {to}", where))
        if spender == ZERO:
            findings.append(finding("medium", "APPROVE_ZERO_SPENDER",
                                    "approve spender is the zero address", where))
    elif kind == "approval_for_all" and word_int(data, 1):
        findings.append(finding("high", "APPROVAL_FOR_ALL",
                                f"operator {word_addr(data,0)} can move every token in {to}", where))
    elif kind in ("erc20_transfer", "erc20_transfer_from"):
        recip = word_addr(data, 0 if kind == "erc20_transfer" else 1)
        if recip == ZERO:
            findings.append(finding("high", "TRANSFER_TO_ZERO",
                                    "token transfer recipient is the zero address (burn/loss)", where))
        if recip is not None and policy.get("allowed_recipients") is not None \
                and recip not in policy["allowed_recipients"]:
            findings.append(finding("high", "RECIPIENT_NOT_ALLOWED",
                                    f"recipient {recip} not in policy allowed_recipients", where))
        if kind == "erc20_transfer_from" and safe_addr:
            src = word_addr(data, 0)
            if src is not None and src != safe_addr:
                findings.append(finding("medium", "TRANSFER_FROM_THIRD_PARTY",
                    f"transferFrom pulls from {src}, not the Safe: verify that "
                    "allowance/ownership story before signing", where))
    elif kind == "permit2_approve":
        amt, spender = word_int(data, 2), word_addr(data, 1)
        if amt is not None and amt >= EFFECTIVELY_UNLIMITED:
            findings.append(finding("high", "UNLIMITED_APPROVE",
                f"unlimited Permit2 approval ({amt}) to {spender} "
                f"on token {word_addr(data,0)}", where))
        elif amt:
            findings.append(finding("medium", "APPROVE",
                f"Permit2 approval of {amt} raw units to {spender} "
                f"on token {word_addr(data,0)}", where))
        if spender == ZERO:
            findings.append(finding("medium", "APPROVE_ZERO_SPENDER",
                                    "Permit2 approve spender is the zero address", where))
    elif kind == "permit":
        owner, spender, amt = word_addr(data, 0), word_addr(data, 1), word_int(data, 2)
        unlimited = amt is not None and amt >= EFFECTIVELY_UNLIMITED
        if safe_addr and owner == safe_addr:
            findings.append(finding("high", "PERMIT_GRANT",
                f"EIP-2612 permit grants {'UNLIMITED' if unlimited else amt} "
                f"allowance on token {to} to {spender} (deadline {word_int(data,3)})",
                where))
        elif owner is not None:
            findings.append(finding("medium", "PERMIT_GRANT",
                f"EIP-2612 permit for owner {owner} (not this Safe) granting "
                f"{'UNLIMITED' if unlimited else amt} to {spender} on token {to}",
                where))
    elif kind == "nft_transfer":
        recip = word_addr(data, 1)
        if recip == ZERO:
            findings.append(finding("high", "TRANSFER_TO_ZERO",
                                    "NFT transfer recipient is the zero address (burn/loss)", where))
        if recip is not None and policy.get("allowed_recipients") is not None \
                and recip not in policy["allowed_recipients"]:
            findings.append(finding("high", "RECIPIENT_NOT_ALLOWED",
                                    f"recipient {recip} not in policy allowed_recipients", where))
    elif kind == "sign_message":
        findings.append(finding("medium", "SIGN_MESSAGE",
                                "Safe signMessage: check what the message authorises off-chain", where))
    elif data and kind is None:
        findings.append(finding("medium", "UNKNOWN_SELECTOR",
                                f"undecoded calldata: {desc['summary']}", where))
    if data and 0 < len(data) < 4:
        findings.append(finding("high", "SHORT_CALLDATA",
                                f"calldata is {len(data)} byte(s), no selector", where))
    return desc

def normalize_tx(raw, idx):
    if not isinstance(raw, dict):
        raise InputError(f"tx[{idx}] must be an object")
    # Transaction Builder shape: {"to","value","data"} (+ optional operation)
    tx = {
        "to": norm_addr(raw.get("to"), f"tx[{idx}].to"),
        "value": parse_int(raw.get("value", 0), f"tx[{idx}].value", MAX_UINT256),
        "data": parse_data(raw.get("data", raw.get("dataHex", "0x")), f"tx[{idx}].data"),
        "operation": parse_int(raw.get("operation", 0), f"tx[{idx}].operation", MAX_UINT256),
        "safeTxGas": parse_int(raw.get("safeTxGas", 0), f"tx[{idx}].safeTxGas", MAX_UINT256),
        "baseGas": parse_int(raw.get("baseGas", 0), f"tx[{idx}].baseGas", MAX_UINT256),
        "gasPrice": parse_int(raw.get("gasPrice", 0), f"tx[{idx}].gasPrice", MAX_UINT256),
        "gasToken": norm_addr(raw.get("gasToken") or ZERO, f"tx[{idx}].gasToken"),
        "refundReceiver": norm_addr(raw.get("refundReceiver") or ZERO,
                                     f"tx[{idx}].refundReceiver"),
        "nonce": parse_int(raw["nonce"], f"tx[{idx}].nonce", MAX_UINT256) if raw.get("nonce") is not None else None,
        "safe": norm_addr(raw["safe"], f"tx[{idx}].safe") if raw.get("safe") else None,
        "chain_id": parse_int(raw["chainId"], f"tx[{idx}].chainId", MAX_UINT256) if raw.get("chainId") is not None else None,
        "claimed_hash": raw.get("safeTxHash"),
    }
    return tx

def extract_txs(doc):
    if isinstance(doc, list):
        return doc
    if isinstance(doc, dict):
        if isinstance(doc.get("results"), list):
            return doc["results"]
        if isinstance(doc.get("transactions"), list):  # Transaction Builder batch
            return doc["transactions"]
        return [doc]
    raise InputError("input must be a transaction object, list, or queue page")

def audit(doc, policy):
    policy = load_policy(policy)
    raws = extract_txs(doc)
    if not raws:
        raise InputError("no transactions in input")
    safe_addr = policy.get("safe_address")
    chain_id = policy.get("chain_id")
    version = str(policy.get("safe_version", "1.3.0"))
    out = []
    seen_nonce = {}
    for idx, raw in enumerate(raws):
        tx = normalize_tx(raw, idx)
        where = f"tx[{idx}]"
        findings = []
        eff_safe = tx["safe"] or safe_addr
        eff_chain = tx["chain_id"] if tx["chain_id"] is not None else chain_id
        if safe_addr and tx["safe"] and tx["safe"] != safe_addr:
            findings.append(finding("critical", "SAFE_MISMATCH",
                f"tx is for Safe {tx['safe']}, policy expects {safe_addr} "
                "(lookalike-Safe check)", where))
        if chain_id is not None and tx["chain_id"] is not None and tx["chain_id"] != chain_id:
            findings.append(finding("critical", "CHAIN_MISMATCH",
                f"tx chainId {tx['chain_id']} != policy {chain_id}", where))
        # gas-refund fields: normally all zero; nonzero pays the executor
        if tx["gasPrice"] or tx["safeTxGas"] or tx["baseGas"] \
                or tx["gasToken"] != ZERO or tx["refundReceiver"] != ZERO:
            sev = "high" if policy.get("require_zero_gas_refund", True) else "medium"
            findings.append(finding(sev, "GAS_REFUND_NONZERO",
                f"gas refund fields nonzero (safeTxGas={tx['safeTxGas']} baseGas={tx['baseGas']} "
                f"gasPrice={tx['gasPrice']} gasToken={tx['gasToken']} "
                f"refundReceiver={tx['refundReceiver']}): executor gets paid from the Safe", where))
        if tx["nonce"] is not None and policy.get("expected_nonce") is not None:
            gap = tx["nonce"] - policy["expected_nonce"]
            if gap < 0:
                findings.append(finding("high", "NONCE_STALE",
                    f"nonce {tx['nonce']} < expected {policy['expected_nonce']} (already executed/replaced)", where))
            elif gap > policy.get("max_nonce_gap", 0):
                findings.append(finding("medium", "NONCE_GAP",
                    f"nonce {tx['nonce']} is {gap} ahead of expected {policy['expected_nonce']}: "
                    "signing a future-nonce tx lets it execute later out of context", where))
        desc = audit_call(tx, policy, where, eff_safe, findings)
        hashes = None
        if eff_safe and tx["nonce"] is not None:
            try:
                hashes = safe_tx_hash(tx, eff_safe, eff_chain, version)
            except InputError as e:
                findings.append(finding("medium", "HASH_NOT_COMPUTED", str(e), where))
            if hashes and tx["claimed_hash"]:
                claimed = str(tx["claimed_hash"]).strip().lower()
                if claimed != hashes["safe_tx_hash"]:
                    findings.append(finding("critical", "HASH_MISMATCH",
                        f"claimed safeTxHash {claimed} != recomputed {hashes['safe_tx_hash']}: "
                        "the fields you were shown are not the fields that hash was made from", where))
        elif tx["claimed_hash"]:
            findings.append(finding("medium", "HASH_UNVERIFIED",
                "safeTxHash present but safe address/nonce missing, cannot recompute", where))
        if tx["nonce"] is not None:
            fp = (tx["to"], tx["value"], tx["data"], tx["operation"],
                  tx["safe"], tx["chain_id"])
            if tx["nonce"] in seen_nonce:
                prev_idx, prev_fp = seen_nonce[tx["nonce"]]
                if fp == prev_fp:
                    findings.append(finding("low", "DUPLICATE_TX",
                        f"identical to tx[{prev_idx}] (same nonce {tx['nonce']}): "
                        "duplicate queue entry", where))
                else:
                    findings.append(finding("medium", "DUPLICATE_NONCE",
                        f"nonce {tx['nonce']} also used by tx[{prev_idx}] with "
                        "different fields: competing/replacement proposals -- "
                        "signing both lets either execute", where))
            else:
                seen_nonce[tx["nonce"]] = (idx, fp)
        findings.sort(key=lambda f: -SEV[f["severity"]])
        out.append({
            "index": idx, "to": tx["to"], "value_wei": str(tx["value"]),
            "operation": tx["operation"], "nonce": tx["nonce"],
            "summary": desc["summary"], "function": desc["function"],
            "hashes": hashes, "findings": findings,
            "verdict": ("DO_NOT_SIGN" if any(SEV[f["severity"]] >= 3 for f in findings)
                        else "REVIEW" if findings else "OK"),
        })
    worst = max((SEV[f["severity"]] for t in out for f in t["findings"]), default=0)
    return {"transactions": out, "worst_severity":
            next((k for k, v in SEV.items() if v == worst), None),
            "counts": {s: sum(1 for t in out for f in t["findings"] if f["severity"] == s)
                       for s in SEV}}

def main(argv=None):
    ap = argparse.ArgumentParser(description="Offline Safe multisig transaction policy gate")
    ap.add_argument("input", nargs="?", default="-", help="tx JSON file, or - for stdin")
    ap.add_argument("--policy", help="policy JSON file")
    ap.add_argument("--safe", help="Safe address (overrides policy)")
    ap.add_argument("--chain-id", type=int)
    ap.add_argument("--safe-version", default=None, help="e.g. 1.3.0 (default) or 1.1.1")
    ap.add_argument("--fail-on", choices=list(SEV), default="high")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args(argv)
    try:
        text = sys.stdin.read() if args.input == "-" else open(args.input).read()
        doc = json.loads(text)
        policy = {}
        if args.policy:
            policy = load_policy(json.loads(open(args.policy).read()))
        if args.safe:
            policy["safe_address"] = norm_addr(args.safe, "--safe")
        if args.chain_id is not None:
            policy["chain_id"] = args.chain_id
        if args.safe_version:
            policy["safe_version"] = args.safe_version
        report = audit(doc, policy)
    except (InputError, json.JSONDecodeError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for t in report["transactions"]:
            print(f"[{t['verdict']}] tx[{t['index']}] nonce={t['nonce']} "
                  f"op={t['operation']} {t['summary']}")
            if t["hashes"]:
                print(f"  domain {t['hashes']['domain_hash']}")
                print(f"  message {t['hashes']['message_hash']}")
                print(f"  safeTxHash {t['hashes']['safe_tx_hash']}")
            for f in t["findings"]:
                print(f"  {f['severity'].upper():8} {f['code']} ({f['where']}): {f['message']}")
        print("counts:", report["counts"])
    worst = SEV[report["worst_severity"]] if report["worst_severity"] else 0
    return 3 if worst >= SEV[args.fail_on] else 0

if __name__ == "__main__":
    sys.exit(main())
