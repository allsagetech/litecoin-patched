"""Offline checks for the DRIVE schedule used by the private Signet rehearsals."""
import unittest

from evm_issuance import issued, subsidy
from rehearse_evm import check_issuance, check_profile, program
from test_framework.messages import hash256


class DriveIssuanceTest(unittest.TestCase):
    def test_block_rewards(self):
        # Expected amounts in half-DRIVE units keep the permanent tail exact.
        for height, halves in ((0, 0), (1, 5000),
                               (3_000_000, 5000), (3_000_001, 2500),
                               (6_000_000, 2500), (6_000_001, 1250),
                               (9_000_000, 1250), (9_000_001, 625),
                               (12_000_001, 625)):
            with self.subTest(height=height):
                self.assertEqual(subsidy(height), halves * 10**18 // 2)
                if height:
                    self.assertEqual(issued(height) - issued(height - 1), subsidy(height))

    def test_issuance_and_closure(self):
        report = {"profile": {"genesis_state_root": "root"}, "retirement": {"proposal": {"evm_height": 104}}}
        state = {"committed": {"phase": "active"}, "state_root": "root", "reward_queue": {"count": 0},
                 "vault": 0, "spendable": 0, "premine_nonce": 0, "premine_balance_atoms": str(3_750_000_000 * 10**18)}
        for height, drive in ((0, 3_750_000_000), (3_000_000, 11_250_000_000), (6_000_000, 15_000_000_000),
                              (9_000_000, 16_875_000_000), (12_000_000, 17_812_500_000)):
            with self.subTest(height=height):
                state.update(evm_height=height, issued_atoms=str(drive * 10**18))
                check_issuance(report, state)
        state.update(evm_height=204, committed={"phase": "closed"}, issued_atoms=str(3_750_260_000 * 10**18))
        check_issuance(report, state)
        state["issued_atoms"] = str(issued(204))
        with self.assertRaises(AssertionError):
            check_issuance(report, state)

    def test_profile_commits_to_miner_rewards(self):
        recipient = "2e852519888fe0722510a2afc60c0630ca6a78ed"
        root = "ab" * 32
        manifest = ("LiteDrive-EVM-LIP007-private-issuance-v3 lip007=1 drivefees=miner100 "
                    "premine=3750000000 vesting=none initial_subsidy=2500 halving_interval=3000000 "
                    "halvings=3 first_paid_height=1 schedule=halvings-permanent-tail closed_subsidy=0 "
                    f"premine_recipient={recipient} genesis_state_root={root} "
                    "producer=100 foundation=0 subsidy_maturity=100")

        def verify(text):
            # Recompute both commitments so a wrong economic field alone must cause rejection.
            rules = hash256(b"LIP5/rules" + text.encode())
            check_profile({"owner": "01" * 20, "program": program("01" * 20), "token": "02" * 20,
                           "premine_recipient": recipient, "genesis_state_root": root,
                           "manifest": text.encode().hex(), "rules": rules.hex(),
                           "genesis": hash256(b"LIP7/genesis" + rules).hex()})

        verify(manifest)
        for field in ("premine", "initial_subsidy", "halving_interval", "halvings", "schedule",
                      "first_paid_height", "closed_subsidy", "drivefees", "producer", "foundation", "subsidy_maturity"):
            with self.subTest(field=field), self.assertRaisesRegex(AssertionError, "Wrong LiteDrive profile"):
                verify(" ".join(part for part in manifest.split() if not part.startswith(field + "=")))


if __name__ == "__main__":
    unittest.main()
