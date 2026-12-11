"""Collection preparation remains source metadata, not a native run or contract."""
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class CollectionPreparationPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = json.loads((ROOT / 'tools/collection-preparation-policy.json').read_text(encoding='utf8'))
        cls.catalog = json.loads((ROOT / 'catalog/collectors.json').read_text(encoding='utf8'))['collectors']

    def test_every_remaining_collector_has_its_own_preparation(self):
        expected = {entry['id'] for entry in self.catalog} - {'WindowsFirewall'}
        self.assertEqual(set(self.policy['collectors']), expected)
        self.assertEqual(len(expected), 31)
        self.assertEqual(sum(len(entry['coverage']) for entry in self.catalog if entry['id'] in expected), 95)
        for name, row in self.policy['collectors'].items():
            with self.subTest(collector=name):
                self.assertEqual(set(row), {'gates', 'privacy', 'measurements'})
                for values in row.values():
                    self.assertTrue(values)
                    self.assertEqual(len(values), len(set(values)))
                    self.assertTrue(all(isinstance(value, str) and value.strip() for value in values))

    def test_preparation_preserves_unresolved_representation_and_scope_gates(self):
        rows = self.policy['collectors']
        for name, token in [
            ('WindowsDefender', 'ASR_IDS_ACTIONS_PAIRING_UNPROVEN_BLOCK_AMBIGUOUS_PROJECTION'),
            ('LocalUsers', 'HISTORICAL_SID_JSON_PROJECTION_BLOCKED_PENDING_VERIFICATION'),
            ('BitLocker', 'VERIFY_CAPACITYGB_NATIVE_TYPE_AND_EXACT_NUMERIC_REPRESENTATION'),
            ('DNSAndProxy', 'HKCU_PROXY_REQUIRES_CURRENT_USER_SCOPE_NOT_MACHINE'),
            ('PowerShellLogging', 'HKCU_AND_HKLM_POLICIES_REQUIRE_DISTINCT_SOURCE_SCOPES'),
            ('PrivilegeRights', 'SECEDIT_EXPORT_ONLY_NO_CONFIGURE'),
            ('AuditPolicy', 'AUDITPOL_GET_ONLY'),
            ('InstalledSoftware', 'NO_WIN32_PRODUCT_QUERY'),
        ]:
            with self.subTest(collector=name):
                self.assertIn(token, rows[name]['gates'])
        self.assertIn('AUTHORIZE_HOST_SOURCES_SCOPE_AND_BUDGET_BEFORE_NATIVE_LAB', self.policy['commonGates'])
        self.assertIn('NO_WINDOWS_VALIDATED_FROM_STATIC_OR_SYNTHETIC_TESTS', self.policy['commonGates'])


if __name__ == '__main__':
    unittest.main()
