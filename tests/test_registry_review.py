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
        self.assertEqual(rows['windows.smartScreen.policy.enableSmartScreen']['registryKind'], 'DWord')
        self.assertEqual(sum(row['registryKind'] is not None for row in rows.values()), 25)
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
            self.assertIn(urlsplit(source['url']).hostname, {'learn.microsoft.com', 'raw.githubusercontent.com', 'download.microsoft.com'})
            self.assertNotIn('/answers/', source['url'])

    def test_documented_types_have_bound_declarations_without_changing_native_maturity(self):
        rows = {r['propertyId']: r for r in self.review['propertyReviews']}
        for row in rows.values():
            if 'documentaryTypeProof' in row:
                proof = row['documentaryTypeProof']
                self.assertEqual(proof['registryKind'], row['registryKind'])
                self.assertIn(proof['sourceRef'], row['references'])
                self.assertEqual(proof['nativeValidation'], 'NOT_RUN')
        user = rows['windows.uac.policies.consentPromptBehaviorUser']
        self.assertEqual([d['values'] for d in user['valueDomainsBySource']], [['0', '1'], ['0', '1', '3']])
        self.assertIn('3', user['registryValues'])
        self.assertEqual(user['domainResolution'], 'KEEP_VERSIONED_DOMAINS_NO_VALUE_REJECTION')
        self.assertEqual(self.review['documentaryWorkbook']['bindingMatches'], 24)
        self.assertNotIn('workbookBindingProofs', rows['windows.systemHardening.lsa.runAsPPL'])
        self.assertNotIn('workbookBindingProofs', rows['windows.smartScreen.explorer.smartScreenEnabled'])
        self.assertNotIn('workbookBindingProofs', rows['windows.smartScreen.edge.smartScreenPuaEnabled'])

    def test_published_configuration_types_do_not_import_values_or_compliance_rules(self):
        source = self.review['documentaryConfiguration']
        self.assertEqual(source['matchedProperties'], 20)
        self.assertEqual(source['newlyDocumentedKinds'], 12)
        self.assertFalse(source['configurationValuesExported'])
        self.assertFalse(source['policiesImported'])
        self.assertEqual(source['sha256'], 'b75439a231c64edaccaad16a16268d199f56ce78273104e117d893f82cf174a5')
        for row in self.review['propertyReviews']:
            for proof in row.get('configurationTypeProofs', []):
                self.assertEqual(proof['registryKind'], row['registryKind'])
                self.assertEqual(proof['nativeValidation'], 'NOT_RUN')
                self.assertIn(proof['sourceRef'], row['references'])
                self.assertRegex(proof['memberSha256'], '^[0-9a-f]{64}$')
                self.assertNotIn('value', proof); self.assertNotIn('data', proof)
                self.assertIn('/Machine/', proof['member'])
        gaps = {row['propertyId'] for row in self.review['propertyReviews'] if row['registryKind'] is None}
        self.assertEqual(gaps, {
            'windows.systemHardening.lsa.runAsPPLBoot', 'windows.systemHardening.lsa.disableDomainCreds',
            'windows.systemHardening.removableStorage.deny_All',
            'windows.systemHardening.remoteAssistance.fAllowUnsolicited', 'windows.smartScreen.explorer.smartScreenEnabled'})
        anonymous = next(row for row in self.review['propertyReviews'] if row['propertyId'] == 'windows.systemHardening.lsa.everyoneIncludesAnonymous')
        self.assertEqual(anonymous['registryKind'], 'DWord')
        self.assertIsNone(anonymous['registryValues'])
        self.assertIn('NOT_VALUE_DOMAIN', anonymous['documentaryTypeProof']['proofScope'])


if __name__ == '__main__':
    unittest.main()
