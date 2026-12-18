import json, os, subprocess, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import safetx_gate as sg

SAFE = "0x1111111111111111111111111111111111111111"
TOKEN = "0x2222222222222222222222222222222222222222"
ALICE = "0x3333333333333333333333333333333333333333"
EVIL = "0x4444444444444444444444444444444444444444"
MULTISEND = "0x40A2aCCbd92BCA938b02010E17A5b8929b49130D"  # canonical MultiSendCallOnly 1.3.0
POLICY = {"safe_address": SAFE, "chain_id": 8453, "expected_nonce": 7,
          "current_threshold": 3}

def enc(sig, *words):
    out = sg.selector(sig)[2:]
    for w in words:
        if isinstance(w, str) and w.startswith("0x") and len(w) == 42:
            out += "0" * 24 + w[2:]
        else:
            out += format(int(w), "064x")
    return "0x" + out

def tx(**kw):
    base = {"to": TOKEN, "value": "0",
            "data": enc("transfer(address,uint256)", ALICE, 1000),
            "operation": 0, "nonce": 7, "safe": SAFE, "chainId": 8453}
    base.update(kw)
    return base

def codes(report, i=0):
    return {f["code"] for f in report["transactions"][i]["findings"]}

def multisend_data(calls):
    payload = b""
    for op, to, value, data in calls:
        payload += bytes([op]) + bytes.fromhex(to[2:]) + value.to_bytes(32, "big") \
            + len(data).to_bytes(32, "big") + data
    pad = (32 - len(payload) % 32) % 32
    body = (32).to_bytes(32, "big") + len(payload).to_bytes(32, "big") + payload + b"\x00" * pad
    return "0x" + sg.selector("multiSend(bytes)")[2:] + body.hex()

class TestPrimitives(unittest.TestCase):
    def test_keccak_empty(self):
        self.assertEqual(sg.keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    def test_known_selectors(self):
        self.assertEqual(sg.selector("transfer(address,uint256)"), "0xa9059cbb")
        self.assertEqual(sg.selector("approve(address,uint256)"), "0x095ea7b3")
        self.assertEqual(sg.selector("multiSend(bytes)"), "0x8d80ff0a")
    def test_hash_deterministic_and_field_sensitive(self):
        t = sg.normalize_tx(tx(), 0)
        h1 = sg.safe_tx_hash(t, SAFE, 8453)
        self.assertEqual(h1, sg.safe_tx_hash(t, SAFE, 8453))
        t2 = dict(t, nonce=8)
        self.assertNotEqual(h1["safe_tx_hash"], sg.safe_tx_hash(t2, SAFE, 8453)["safe_tx_hash"])
        self.assertNotEqual(h1["domain_hash"],
                            sg.safe_tx_hash(t, SAFE, 1)["domain_hash"])
    def test_old_version_domain_ignores_chain(self):
        t = sg.normalize_tx(tx(), 0)
        a = sg.safe_tx_hash(t, SAFE, 8453, "1.1.1")
        b = sg.safe_tx_hash(t, SAFE, 1, "1.1.1")
        self.assertEqual(a, b)

class TestAudit(unittest.TestCase):
    def test_clean_transfer_ok(self):
        r = sg.audit(tx(), dict(POLICY))
        self.assertEqual(r["transactions"][0]["verdict"], "OK")
        self.assertIsNotNone(r["transactions"][0]["hashes"])
    def test_delegatecall_unknown_critical(self):
        r = sg.audit(tx(to=EVIL, operation=1, data="0x12345678"), dict(POLICY))
        self.assertIn("DELEGATECALL_UNKNOWN", codes(r))
        self.assertEqual(r["transactions"][0]["verdict"], "DO_NOT_SIGN")
    def test_delegatecall_allowlisted_medium(self):
        p = dict(POLICY, delegatecall_allowlist=[EVIL])
        r = sg.audit(tx(to=EVIL, operation=1, data="0x12345678"), p)
        self.assertIn("DELEGATECALL_ALLOWLISTED", codes(r))
        self.assertNotIn("DELEGATECALL_UNKNOWN", codes(r))
    def test_unlimited_approve(self):
        data = enc("approve(address,uint256)", EVIL, sg.MAX_UINT256)
        r = sg.audit(tx(data=data), dict(POLICY))
        self.assertIn("UNLIMITED_APPROVE", codes(r))
    def test_approval_for_all(self):
        data = enc("setApprovalForAll(address,bool)", EVIL, 1)
        self.assertIn("APPROVAL_FOR_ALL", codes(sg.audit(tx(data=data), dict(POLICY))))
        data0 = enc("setApprovalForAll(address,bool)", EVIL, 0)
        self.assertNotIn("APPROVAL_FOR_ALL", codes(sg.audit(tx(data=data0), dict(POLICY))))
    def test_admin_threshold_to_one(self):
        data = enc("changeThreshold(uint256)", 1)
        r = sg.audit(tx(to=SAFE, data=data), dict(POLICY))
        self.assertTrue({"SAFE_ADMIN_OP", "THRESHOLD_TO_ONE"} <= codes(r))
    def test_admin_threshold_lowered(self):
        data = enc("addOwnerWithThreshold(address,uint256)", EVIL, 2)
        r = sg.audit(tx(to=SAFE, data=data), dict(POLICY))
        self.assertTrue({"SAFE_ADMIN_OP", "THRESHOLD_LOWERED"} <= codes(r))
    def test_enable_module_admin(self):
        data = enc("enableModule(address)", EVIL)
        self.assertIn("SAFE_ADMIN_OP", codes(sg.audit(tx(to=SAFE, data=data), dict(POLICY))))
    def test_gas_refund_nonzero(self):
        r = sg.audit(tx(gasPrice="100", refundReceiver=EVIL), dict(POLICY))
        self.assertIn("GAS_REFUND_NONZERO", codes(r))
    def test_hash_mismatch(self):
        r = sg.audit(tx(safeTxHash="0x" + "ab" * 32), dict(POLICY))
        self.assertIn("HASH_MISMATCH", codes(r))
    def test_hash_match_clean(self):
        t = sg.normalize_tx(tx(), 0)
        h = sg.safe_tx_hash(t, SAFE, 8453)["safe_tx_hash"]
        r = sg.audit(tx(safeTxHash=h), dict(POLICY))
        self.assertEqual(codes(r), set())
    def test_safe_and_chain_mismatch(self):
        r = sg.audit(tx(safe=EVIL, chainId=1), dict(POLICY))
        self.assertTrue({"SAFE_MISMATCH", "CHAIN_MISMATCH"} <= codes(r))
    def test_nonce_stale_and_gap(self):
        self.assertIn("NONCE_STALE", codes(sg.audit(tx(nonce=3), dict(POLICY))))
        self.assertIn("NONCE_GAP", codes(sg.audit(tx(nonce=12), dict(POLICY))))
    def test_policy_target_selector_value_recipient(self):
        p = dict(POLICY, allowed_targets=[TOKEN], max_value_wei=10,
                 allowed_recipients=[ALICE],
                 allowed_selectors=["transfer(address,uint256)"])
        self.assertEqual(codes(sg.audit(tx(), p)), set())
        r = sg.audit(tx(to=EVIL, value="999",
                        data=enc("transfer(address,uint256)", EVIL, 5)), p)
        self.assertTrue({"TARGET_NOT_ALLOWED", "VALUE_OVER_POLICY",
                         "RECIPIENT_NOT_ALLOWED"} <= codes(r))
        r2 = sg.audit(tx(data=enc("approve(address,uint256)", ALICE, 5)), p)
        self.assertIn("SELECTOR_NOT_ALLOWED", codes(r2))
    def test_denied_target_and_zero(self):
        p = dict(POLICY, denied_targets=[EVIL])
        self.assertIn("DENIED_TARGET", codes(sg.audit(tx(to=EVIL), p)))
        self.assertIn("ZERO_TARGET", codes(sg.audit(tx(to=sg.ZERO, data="0x"), dict(POLICY))))
    def test_unknown_selector_medium(self):
        r = sg.audit(tx(data="0xdeadbeef" + "00" * 32), dict(POLICY))
        self.assertIn("UNKNOWN_SELECTOR", codes(r))
        self.assertEqual(r["transactions"][0]["verdict"], "REVIEW")
    def test_multisend_unpacks_and_flags_inner(self):
        inner_ok = bytes.fromhex(enc("transfer(address,uint256)", ALICE, 5)[2:])
        inner_bad = bytes.fromhex(enc("approve(address,uint256)", EVIL, sg.MAX_UINT256)[2:])
        data = multisend_data([(0, TOKEN, 0, inner_ok), (0, TOKEN, 0, inner_bad)])
        r = sg.audit(tx(to=MULTISEND, operation=1, data=data), dict(POLICY))
        self.assertIn("UNLIMITED_APPROVE", codes(r))
        self.assertNotIn("DELEGATECALL_UNKNOWN", codes(r))  # multisend op=1 is normal
    def test_multisend_inner_delegatecall(self):
        data = multisend_data([(1, EVIL, 0, b"\x12\x34\x56\x78")])
        r = sg.audit(tx(to=MULTISEND, operation=1, data=data), dict(POLICY))
        self.assertIn("DELEGATECALL_UNKNOWN", codes(r))
    def test_multisend_malformed(self):
        data = "0x8d80ff0a" + "00" * 10
        r = sg.audit(tx(to=MULTISEND, operation=1, data=data), dict(POLICY))
        self.assertIn("MULTISEND_MALFORMED", codes(r))
    def test_queue_page_and_batch_shapes(self):
        r = sg.audit({"results": [tx(), tx(nonce=8)]}, dict(POLICY))
        self.assertEqual(len(r["transactions"]), 2)
        r2 = sg.audit({"transactions": [{"to": ALICE, "value": "100", "data": "0x"}]}, {})
        self.assertEqual(r2["transactions"][0]["verdict"], "OK")
    def test_bad_input_raises(self):
        for bad in ({"to": "nope"}, {"to": TOKEN, "value": "-5"},
                    {"to": TOKEN, "data": "0xzz"}, [], 42):
            with self.assertRaises(sg.InputError):
                sg.audit(bad, {})

class TestV020(unittest.TestCase):
    def test_multisend_selector_spoof_delegatecall_critical(self):
        # Regression: delegatecall to any contract carrying the multiSend
        # selector used to audit OK with zero findings.
        data = multisend_data([(0, ALICE, 0, b"")])
        r = sg.audit(tx(to=EVIL, operation=1, data=data), dict(POLICY))
        self.assertIn("DELEGATECALL_UNKNOWN", codes(r))
        self.assertEqual(r["transactions"][0]["verdict"], "DO_NOT_SIGN")
    def test_canonical_multisend_delegatecall_ok_and_target_exempt(self):
        data = multisend_data([(0, ALICE, 0, b"")])
        p = dict(POLICY, allowed_targets=[TOKEN])
        data = multisend_data([(0, TOKEN, 0, b"")])
        r = sg.audit(tx(to=MULTISEND, operation=1, data=data), p)
        self.assertEqual(codes(r), set())
    def test_policy_multisend_contracts(self):
        data = multisend_data([(0, ALICE, 0, b"")])
        p = dict(POLICY, multisend_contracts=[EVIL])
        r = sg.audit(tx(to=EVIL, operation=1, data=data), p)
        self.assertNotIn("DELEGATECALL_UNKNOWN", codes(r))
    def test_multisend_via_call_medium(self):
        data = multisend_data([(0, ALICE, 0, b"")])
        r = sg.audit(tx(to=MULTISEND, operation=0, data=data), dict(POLICY))
        self.assertIn("MULTISEND_VIA_CALL", codes(r))
    def test_truncated_known_calldata_high(self):
        for sig in ("approve(address,uint256)", "transfer(address,uint256)",
                    "setApprovalForAll(address,bool)"):
            r = sg.audit(tx(data=sg.selector(sig)), dict(POLICY))
            self.assertIn("TRUNCATED_CALLDATA", codes(r), sig)
    def test_native_recipient_allowlist(self):
        p = dict(POLICY, allowed_recipients=[ALICE])
        r = sg.audit(tx(to=EVIL, value="1000", data="0x"), p)
        self.assertIn("RECIPIENT_NOT_ALLOWED", codes(r))
        r2 = sg.audit(tx(to=ALICE, value="1000", data="0x"), p)
        self.assertNotIn("RECIPIENT_NOT_ALLOWED", codes(r2))
    def test_effectively_unlimited_approve(self):
        data = enc("approve(address,uint256)", EVIL, 1 << 255)
        self.assertIn("UNLIMITED_APPROVE", codes(sg.audit(tx(data=data), dict(POLICY))))
    def test_permit2_unlimited_and_permit_grant(self):
        data = enc("approve(address,address,uint160,uint48)",
                   TOKEN, EVIL, (1 << 160) - 1, 9999999999)
        r = sg.audit(tx(to=sg.PERMIT2, data=data), dict(POLICY))
        self.assertIn("UNLIMITED_APPROVE", codes(r))
        data = enc("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
                   SAFE, EVIL, sg.MAX_UINT256, 9999999999, 27, 0, 0)
        self.assertIn("PERMIT_GRANT", codes(sg.audit(tx(data=data), dict(POLICY))))
    def test_nft_transfer_recipient(self):
        p = dict(POLICY, allowed_recipients=[ALICE])
        data = enc("safeTransferFrom(address,address,uint256)", SAFE, EVIL, 7)
        self.assertIn("RECIPIENT_NOT_ALLOWED",
                      codes(sg.audit(tx(data=data), p)))
    def test_dirty_address_word(self):
        data = sg.selector("transfer(address,uint256)") + "ff" * 12 + ALICE[2:] \
            + format(5, "064x")
        self.assertIn("DIRTY_ADDRESS_WORD", codes(sg.audit(tx(data=data), dict(POLICY))))
    def test_policy_strict(self):
        with self.assertRaises(sg.InputError):
            sg.audit(tx(), dict(POLICY, allowed_target=[TOKEN]))
        with self.assertRaises(sg.InputError):
            sg.audit(tx(), dict(POLICY, allow_admin_ops="false"))
        with self.assertRaises(sg.InputError):
            sg.audit(tx(), dict(POLICY, allowed_selectors=["transfer"]))
        with self.assertRaises(sg.InputError):
            sg.audit(tx(), dict(POLICY, safe_version="abc"))
    def test_version_1_3_uses_chain_domain(self):
        t = sg.normalize_tx(tx(), 0)
        self.assertEqual(sg.safe_tx_hash(t, SAFE, 8453, "1.3"),
                         sg.safe_tx_hash(t, SAFE, 8453, "v1.3.0"))
    def test_uint256_overflow_is_input_error(self):
        with self.assertRaises(sg.InputError):
            sg.audit(tx(value=str(1 << 256)), dict(POLICY))
    def test_duplicate_nonce(self):
        r = sg.audit([tx(), tx(to=EVIL, value="1", data="0x")], dict(POLICY))
        self.assertIn("DUPLICATE_NONCE", codes(r, 1))
        r2 = sg.audit([tx(), tx()], dict(POLICY))
        self.assertIn("DUPLICATE_TX", codes(r2, 1))


class TestCLI(unittest.TestCase):
    def run_cli(self, doc, *extra):
        here = os.path.join(os.path.dirname(__file__), "..", "safetx_gate.py")
        p = subprocess.run([sys.executable, here, "-", "--json", *extra],
                           input=json.dumps(doc), capture_output=True, text=True)
        return p
    def test_exit_codes(self):
        self.assertEqual(self.run_cli(tx()).returncode, 0)
        evil = tx(to=EVIL, operation=1, data="0x12345678")
        self.assertEqual(self.run_cli(evil).returncode, 3)
        self.assertEqual(self.run_cli({"to": "bad"}).returncode, 2)
    def test_fail_on_medium(self):
        doc = tx(data="0xdeadbeef" + "00" * 32)
        self.assertEqual(self.run_cli(doc).returncode, 0)
        self.assertEqual(self.run_cli(doc, "--fail-on", "medium").returncode, 3)

if __name__ == "__main__":
    unittest.main()
