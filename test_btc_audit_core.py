import struct
import unittest

import btc_nextgen_bips as ng


class TestNextGenBipHardenedRegressions(unittest.TestCase):
    """
    Regression suite closing LEARN_TASKs for:
      - BIP 324 ElligatorSwift transcript binding
      - BIP 352 Silent Payments Taproot parity negation & zero-scalar guards
      - BIP 431 TRUC v3 vsize, self-cycle, duplicate-parent & package bounds
      - BIP 3 strict Author, ISO-8601 Created date, and SPDX checks
    """

    # ------------------------------------------------------------------
    # LEARN-BIP324_ELLSWIFT_BINDING
    # ------------------------------------------------------------------
    def test_bip324_binds_both_ellswift_pubkeys_into_ecdh_and_session(self) -> None:
        x_shared = bytes.fromhex("22" * 32)
        ell_i = bytes.fromhex("44" * 64)
        ell_r = bytes.fromhex("55" * 64)

        base = ng.derive_bip324_session_keys(x_shared, ell_i, ell_r)

        # Flip 1 bit in initiator ElligatorSwift key
        ell_i_mut = bytes([ell_i[0] ^ 0x01]) + ell_i[1:]
        mut_i = ng.derive_bip324_session_keys(x_shared, ell_i_mut, ell_r)
        self.assertNotEqual(base.ecdh_secret, mut_i.ecdh_secret)
        self.assertNotEqual(base.session_id, mut_i.session_id)
        self.assertNotEqual(base.initiator_l, mut_i.initiator_l)

        # Flip 1 bit in responder ElligatorSwift key
        ell_r_mut = bytes([ell_r[0] ^ 0x01]) + ell_r[1:]
        mut_r = ng.derive_bip324_session_keys(x_shared, ell_i, ell_r_mut)
        self.assertNotEqual(base.ecdh_secret, mut_r.ecdh_secret)
        self.assertNotEqual(base.session_id, mut_r.session_id)
        self.assertNotEqual(base.responder_p, mut_r.responder_p)

        # Verify directional separation & network isolation
        self.assertNotEqual(base.initiator_l, base.responder_l)
        self.assertNotEqual(base.initiator_p, base.responder_p)
        self.assertNotEqual(base.garbage_terminator_i, base.garbage_terminator_r)
        signet = ng.derive_bip324_session_keys(x_shared, ell_i, ell_r, network_magic=b"\x0a\x03\xcf\x40")
        self.assertNotEqual(base.session_id, signet.session_id)

    def test_bip324_rejects_zero_shared_secret_and_bad_lengths(self) -> None:
        with self.assertRaises(ValueError):
            ng.derive_bip324_session_keys(b"\x00" * 32, b"\x44" * 64, b"\x55" * 64)
        with self.assertRaises(ValueError):
            ng.derive_bip324_session_keys(b"\x11" * 31, b"\x44" * 64, b"\x55" * 64)
        with self.assertRaises(ValueError):
            ng.derive_bip324_session_keys(b"\x11" * 32, b"\x44" * 63, b"\x55" * 64)
        with self.assertRaises(ValueError):
            ng.derive_bip324_session_keys(b"\x11" * 32, b"\x44" * 64, b"\x55" * 64, network_magic=b"\xf9\xbe")

    # ------------------------------------------------------------------
    # LEARN-BIP352_TAPROOT_PARITY
    # ------------------------------------------------------------------
    def test_bip352_taproot_odd_y_negation_matches_receiver_scanner(self) -> None:
        # Find a deterministic private key whose secp256k1 pubkey has an odd Y-coordinate
        odd_d = next(
            d for d in range(1, 50)
            if (ng.point_mul(ng.SECP256K1_G, d)[1] & 1) == 1  # type: ignore[index]
        )
        odd_sk = odd_d.to_bytes(32, "big")
        odd_pub = ng.point_mul(ng.SECP256K1_G, odd_d)
        assert odd_pub is not None
        # On-chain Taproot output lifts x-only pubkey to even Y (0x02 prefix)
        lifted_taproot_pub_33 = b"\x02" + odd_pub[0].to_bytes(32, "big")

        b_scan_sk = (0x1111).to_bytes(32, "big")
        b_spend_sk = (0x2222).to_bytes(32, "big")
        b_scan_pub = ng.compress_point(ng.point_mul(ng.SECP256K1_G, 0x1111))
        b_spend_pub = ng.compress_point(ng.point_mul(ng.SECP256K1_G, 0x2222))

        # Round-trip Silent Payment Bech32m address (117 chars > 90-char SegWit limit)
        sp_addr = ng.encode_silent_payment_address(b_scan_pub, b_spend_pub, hrp="sp")
        self.assertTrue(sp_addr.startswith("sp1q"))
        hrp, dec_scan, dec_spend = ng.decode_silent_payment_address(sp_addr)
        self.assertEqual((hrp, dec_scan, dec_spend), ("sp", b_scan_pub, b_spend_pub))

        outpoint = (b"\xab" * 32) + struct.pack("<I", 0)

        # Sender marks input as Taproot -> odd-Y scalar MUST be negated to match even-Y on-chain pubkey
        sender_xonly_tr = ng.derive_silent_payment_output_key(
            [(odd_sk, True)], outpoint, dec_scan, dec_spend, k=0
        )
        sender_xonly_legacy = ng.derive_silent_payment_output_key(
            [(odd_sk, False)], outpoint, dec_scan, dec_spend, k=0
        )
        self.assertNotEqual(sender_xonly_tr, sender_xonly_legacy)

        # Receiver scans using lifted even-Y Taproot pubkey -> must match sender_xonly_tr bit-for-bit
        recv_xonly, recv_priv_k = ng.scan_silent_payment_output(
            b_scan_sk, b_spend_sk, [lifted_taproot_pub_33], outpoint, k=0
        )
        self.assertEqual(sender_xonly_tr, recv_xonly)
        derived_pt = ng.point_mul(ng.SECP256K1_G, int.from_bytes(recv_priv_k, "big"))
        assert derived_pt is not None
        self.assertEqual(derived_pt[0].to_bytes(32, "big"), recv_xonly)

    def test_bip352_rejects_cancelling_scalars_and_invalid_inputs(self) -> None:
        b_scan_pub = ng.compress_point(ng.point_mul(ng.SECP256K1_G, 5))
        b_spend_pub = ng.compress_point(ng.point_mul(ng.SECP256K1_G, 7))
        outpoint = (b"\xcd" * 32) + struct.pack("<I", 1)

        # Cancelling scalars d + (N - d) == 0 mod N must fail closed
        sk_pos = (9).to_bytes(32, "big")
        sk_neg = (ng.SECP256K1_N - 9).to_bytes(32, "big")
        with self.assertRaises(ValueError):
            ng.derive_silent_payment_output_key([(sk_pos, False), (sk_neg, False)], outpoint, b_scan_pub, b_spend_pub)

        # Zero private key rejected
        with self.assertRaises(ValueError):
            ng.derive_silent_payment_output_key([(b"\x00" * 32, True)], outpoint, b_scan_pub, b_spend_pub)

        # Bad outpoint length rejected
        with self.assertRaises(ValueError):
            ng.derive_silent_payment_output_key([(sk_pos, False)], b"\x00" * 35, b_scan_pub, b_spend_pub)

    # ------------------------------------------------------------------
    # LEARN-BIP431_TRUC_GUARDS
    # ------------------------------------------------------------------
    def test_bip431_rejects_non_positive_vsize_cycles_and_duplicate_parents(self) -> None:
        for bad_vsize in (0, -1, -500):
            ok, _ = ng.validate_truc_v3_topology(ng.TrucTxNode("tx0", version=3, vsize=bad_vsize), {})
            self.assertFalse(ok)

        # Self-referencing parent cycle
        ok_cycle, _ = ng.validate_truc_v3_topology(
            ng.TrucTxNode("tx_self", version=3, vsize=200, unconfirmed_parents=("tx_self",)), {}
        )
        self.assertFalse(ok_cycle)

        # Duplicate parent IDs
        parent = ng.TrucTxNode("p1", version=3, vsize=400)
        ok_dup, _ = ng.validate_truc_v3_topology(
            ng.TrucTxNode("c1", version=3, vsize=200, unconfirmed_parents=("p1", "p1")),
            {"p1": parent},
        )
        self.assertFalse(ok_dup)

        # Missing parent fails closed
        ok_missing, _ = ng.validate_truc_v3_topology(
            ng.TrucTxNode("c_orphan", version=3, vsize=200, unconfirmed_parents=("unknown_parent",)), {}
        )
        self.assertFalse(ok_missing)

    def test_bip431_enforces_size_depth_sibling_and_version_boundaries(self) -> None:
        p_ok = ng.TrucTxNode("p1", version=3, vsize=10_000)
        self.assertTrue(ng.validate_truc_v3_topology(p_ok, {})[0])

        # Parent > 10,000 vB rejected
        self.assertFalse(ng.validate_truc_v3_topology(ng.TrucTxNode("p_big", version=3, vsize=10_001), {})[0])

        # Valid child <= 1,000 vB
        c_ok = ng.TrucTxNode("c1", version=3, vsize=1_000, unconfirmed_parents=("p1",))
        self.assertTrue(ng.validate_truc_v3_topology(c_ok, {"p1": p_ok})[0])

        # Child > 1,000 vB rejected
        c_big = ng.TrucTxNode("c_big", version=3, vsize=1_001, unconfirmed_parents=("p1",))
        self.assertFalse(ng.validate_truc_v3_topology(c_big, {"p1": p_ok})[0])

        # Sibling conflict rejected
        p_with_child = ng.TrucTxNode("p1", version=3, vsize=500, unconfirmed_children=("c1",))
        c_sibling = ng.TrucTxNode("c2", version=3, vsize=300, unconfirmed_parents=("p1",))
        self.assertFalse(ng.validate_truc_v3_topology(c_sibling, {"p1": p_with_child})[0])

        # Package depth 3 (grandchild) rejected
        gc = ng.TrucTxNode("gc1", version=3, vsize=200, unconfirmed_parents=("c1",))
        self.assertFalse(ng.validate_truc_v3_topology(gc, {"p1": p_ok, "c1": c_ok})[0])

        # Non-v3 spending unconfirmed v3 parent rejected
        v2_child = ng.TrucTxNode("v2c", version=2, vsize=200, unconfirmed_parents=("p1",))
        self.assertFalse(ng.validate_truc_v3_topology(v2_child, {"p1": p_ok})[0])

    # ------------------------------------------------------------------
    # LEARN-BIP3_STRICT_PREAMBLE
    # ------------------------------------------------------------------
    def test_bip3_enforces_author_iso_date_lifecycle_and_spdx(self) -> None:
        valid = (
            "BIP: 360\n"
            "Layer: Consensus (soft fork)\n"
            "Title: Pay-to-Merkle-Root (P2MR)\n"
            "Author: Hunter Beast <hunter@surmount.systems>\n"
            "Status: Draft\n"
            "Type: Specification\n"
            "Created: 2026-01-15\n"
            "License: BSD-3-Clause\n"
        )
        ok, errs = ng.audit_bip3_preamble(valid)
        self.assertTrue(ok, f"Expected valid BIP 3 preamble, got errors: {errs}")

        # Missing Author rejected
        ok_no_auth, errs_no_auth = ng.audit_bip3_preamble(valid.replace("Author: Hunter Beast <hunter@surmount.systems>\n", ""))
        self.assertFalse(ok_no_auth)
        self.assertTrue(any("Author" in e for e in errs_no_auth))

        # Impossible calendar date rejected
        ok_bad_date, errs_bad_date = ng.audit_bip3_preamble(valid.replace("2026-01-15", "2026-02-30"))
        self.assertFalse(ok_bad_date)
        self.assertTrue(any("calendar date" in e for e in errs_bad_date))

        # Legacy BIP 2 status rejected
        ok_legacy, _ = ng.audit_bip3_preamble(valid.replace("Status: Draft", "Status: Final"))
        self.assertFalse(ok_legacy)

        # Unapproved SPDX license rejected
        ok_lic, _ = ng.audit_bip3_preamble(valid.replace("BSD-3-Clause", "PROPRIETARY-1.0"))
        self.assertFalse(ok_lic)

        # Oversized preamble rejected (>16 KiB)
        ok_huge, _ = ng.audit_bip3_preamble(valid + ("X" * 17_000))
        self.assertFalse(ok_huge)

    # ------------------------------------------------------------------
    # SANITY CHECKS FOR RETAINED NEXT-GEN PRIMITIVES (BIP 370 / 360 / 347)
    # ------------------------------------------------------------------
    def test_psbt_v2_p2mr_and_op_cat_invariants(self) -> None:
        raw_psbt = ng.serialize_psbt_v2_global(tx_version=2, input_count=1, output_count=2)
        parsed = ng.parse_psbt_v2_global(raw_psbt)
        self.assertEqual(parsed[bytes([ng.PSBT_GLOBAL_VERSION])], struct.pack("<I", 2))

        spk, addr = ng.build_p2mr_output(b"\x99" * 32, hrp="bc")
        self.assertTrue(spk.startswith(b"\x52\x20"))
        self.assertTrue(addr.startswith("bc1z"))

        self.assertEqual(ng.execute_op_cat([b"ab", b"cd"]), [b"abcd"])
        with self.assertRaises(ValueError):
            ng.execute_op_cat([b"\x01" * 300, b"\x02" * 221])


if __name__ == "__main__":
    unittest.main()
