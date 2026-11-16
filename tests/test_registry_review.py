import hashlib
import json
import unittest
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]


class RegistryDocumentaryReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path = ROOT / 'tools/registry-pilot-definitions.json'
        cls.definitions = json.loads(cls.path.read_text(encoding='utf8'))
        cls.review = json.loads((ROOT / 'tools/registry-pilot-review.json').read_text(encoding='utf8'))

    def test_review_binds_all_thirty_fields_and_a_separate_candidate(self):
        self.assertEqual(self.review['definitionsSha256'], hashlib.sha256(self.path.read_bytes()).hexdigest())
        ids = [row['propertyId'] for row in self.review['propertyReviews']]
        self.assertEqual(len(ids), 30)
        self.assertEqual(len(set(ids)), 30)
        self.assertEqual(set(ids), {prop['id'] for prop in self.definitions['properties']})
        candidates = self.review['candidateProperties']
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]['nativeProperty'], 'EnableUIADesktopToggle')
        self.assertNotIn(candidates[0]['id'], ids)
        self.assertEqual(candidates[0]['collection'], 'NOT_IMPLEMENTED_NOT_IN_ACTIVE_ALLOWLIST')
        for row in self.review['propertyReviews']:
            self.assertEqual(row['nativeValidation'], 'NOT_RUN')
            self.assertTrue(row['requiredFollowup'])
            for reference in row['references']:
                self.assertIn(reference, self.review['sources'])

    def test_csp_payload_types_do_not_become_registry_kinds_or_native_proofs(self):
        rows = {row['propertyId']: row for row in self.review['propertyReviews']}
        self.assertIsNone(rows['windows.systemHardening.removableStorage.deny_All']['registryKind'])
        self.assertIsNone(rows['windows.smartScreen.policy.enableSmartScreen']['registryKind'])
        self.assertEqual(sum(row['registryKind'] is not None for row in rows.values()), 3)
        self.assertFalse(self.review['nativeQueriesPerformed'])
        self.assertFalse(self.review['canonicalWriterEnabled'])
        self.assertFalse(self.review['activeContractsChanged'])

    def test_source_profile_is_pinned_and_not_an_installed_provider_attestation(self):
        profile = self.review['providerProfile']
        self.assertEqual(profile['id'], 'PS7_7_5_4_SOURCE_AUDITED')
        self.assertFalse(profile['installedProviderVerified'])
        self.assertFalse(profile['windowsPowerShell51Verified'])
        self.assertEqual(len(profile['sourceFiles']), 2)
        for source in profile['sourceFiles']:
            self.assertEqual(source['versionTag'], 'v7.5.4')
            self.assertRegex(source['sha256'], r'^[0-9a-f]{64}$')
            self.assertGreater(source['bytes'], 0)
            url = self.review['sources'][source['sourceRef']]['url']
            self.assertTrue(url.startswith('https://raw.githubusercontent.com/PowerShell/PowerShell/v7.5.4/'))
        for source in self.review['sources'].values():
            self.assertIn(urlsplit(source['url']).hostname, {'learn.microsoft.com', 'raw.githubusercontent.com'})
            self.assertNotIn('/answers/', source['url'])


if __name__ == '__main__':
    unittest.main()
