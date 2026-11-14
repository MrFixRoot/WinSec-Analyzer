import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('firewall_lab_analysis', ROOT / 'tools/analyze_firewall_lab_report.py')
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class FirewallLabAnalysisTests(unittest.TestCase):
    def fixture(self):
        measurement = {'sampleLimit': 25, 'rulesObserved': 1,
            'stageTimings': {'nativeQueries': [
                {'operation': 'Ports', 'elapsedMs': 1, 'status': 'SUCCEEDED', 'returned': 1},
                {'operation': 'ReversePorts', 'elapsedMs': 2, 'status': 'SUCCEEDED', 'returned': 1}],
                'associationCheckMs': 0.1, 'allowlistedSizeEstimationMs': 0.1,
                'canonicalProcessingState': 'NOT_IMPLEMENTED_NOT_RUN'},
            'associationLedger': [{'ruleOrdinal': 0, 'source': 'fwPorts',
                'method': 'AssociatedNetFirewallRule', 'forwardQueryIndex': 0,
                'reverseQueryIndex': 1, 'outcome': 'API_ASSOCIATION_CONFIRMED'}],
            'nativeTypeObservations': {}}
        stores = []
        for store in ['ActiveStore', 'PersistentStore']:
            m = copy.deepcopy(measurement); m['policyStore'] = store
            for query in m['stageTimings']['nativeQueries']:
                query['policyStore'] = store
            stores.append(m)
        return {'reportKind': 'FIREWALL_LAB_AGGREGATE', 'elevated': True,
            'powerShell': {'version': '5.1.22621.6133', 'processBitness': 64},
            'os': {'build': 22631, 'installationType': 'Client'},
            'authorization': {'explicitHostMatch': True}, 'sampleKind': 'Cold',
            'capabilities': {}, 'measurements': stores}

    def analyze(self, report):
        return MODULE.analyze(report, {'properties': []}, {'groups': []})

    def test_saved_ledger_can_be_reviewed_without_windows(self):
        result = self.analyze(self.fixture())
        self.assertFalse(result['writerReady'])
        self.assertEqual(result['windowsValidated'], 0)
        self.assertEqual(result['sampleKind'], 'Cold')
        self.assertEqual(result['stores'][0]['queryOperations']['Ports']['elapsedMs'], 1)

    def test_scope_cannot_be_silently_expanded(self):
        report = self.fixture(); report['measurements'][0]['sampleLimit'] = 100
        with self.assertRaisesRegex(ValueError, 'authorized scope'):
            self.analyze(report)

    def test_unmeasured_canonical_stages_remain_null(self):
        result = self.analyze(self.fixture())
        store = result['stores'][0]
        self.assertEqual(store['nativeQueryMs'], 3)
        self.assertEqual(len(store['canonicalStageMs']), 4)
        self.assertTrue(all(value is None for value in store['canonicalStageMs'].values()))

    def test_guessed_association_is_rejected(self):
        report = self.fixture(); report['measurements'][0]['associationLedger'][0]['method'] = 'NameMatch'
        with self.assertRaisesRegex(ValueError, 'method'):
            self.analyze(report)

    def test_reverse_query_must_belong_to_same_store(self):
        report = self.fixture(); report['measurements'][0]['stageTimings']['nativeQueries'][1]['policyStore'] = 'PersistentStore'
        with self.assertRaisesRegex(ValueError, 'Reverse query'):
            self.analyze(report)

    def test_failed_reverse_query_cannot_confirm_association(self):
        report = self.fixture(); report['measurements'][0]['stageTimings']['nativeQueries'][1]['status'] = 'FAILED'
        with self.assertRaisesRegex(ValueError, '1:1'):
            self.analyze(report)

    def test_output_cannot_contain_real_report_inside_repository(self):
        with self.assertRaisesRegex(ValueError, 'outside'):
            MODULE.output_directory(ROOT / 'docs' / 'test-native-analysis', ROOT)
        with tempfile.TemporaryDirectory(prefix='winsec-native-analysis-') as temporary:
            output = MODULE.output_directory(Path(temporary) / 'review', ROOT)
            self.assertTrue(output.is_dir())

    def test_present_null_is_observed_without_validation_promotion(self):
        report = self.fixture()
        info = {'present': 1, 'absent': 0, 'null': 1, 'clrTypes': {}, 'otherRepresentations': 0}
        for m in report['measurements']:
            m['nativeTypeObservations'] = {'fwApplication': {'records': 1, 'fields': {'Package': info}, 'declaredCimTypes': {'Package': 'String'}}}
        result = MODULE.analyze(report, {'properties': []}, {'groups': [{'sourceId': 'fwApplication', 'fields': {'Package': {'kind': 'REMAINDER'}}}]})
        self.assertFalse(result['propertyMatrix'][0]['windowsValidated'])
        self.assertEqual(result['findings'][0]['code'], 'PRESENT_NULL_REQUIRES_LEGACY_NULL_PROVENANCE')

    def test_inconsistent_property_counts_are_rejected(self):
        report = self.fixture()
        report['measurements'][0]['nativeTypeObservations'] = {'fwApplication': {
            'records': 1, 'fields': {'Package': {'present': 2, 'absent': 0, 'null': 0, 'clrTypes': {'System.String': 2}}}}}
        with self.assertRaisesRegex(ValueError, 'presence counts'):
            MODULE.analyze(report, {'properties': []}, {'groups': [{'sourceId': 'fwApplication', 'fields': {'Package': {'kind': 'REMAINDER'}}}]})
