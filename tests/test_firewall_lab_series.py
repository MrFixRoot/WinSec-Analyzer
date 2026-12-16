import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('firewall_series', ROOT / 'tools/summarize_firewall_lab_series.py')
SERIES = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(SERIES)


def report():
    m = {'sampleLimit': 25, 'rulesObserved': 1, 'profilesObserved': 3, 'filtersObserved': 1,
         'identityCollisions': 0, 'identityUnavailable': 0, 'filterKeyCollisions': 0,
         'filterIdentityMissing': 0, 'complexFieldsOmittedFromEstimate': 0, 'uniqueFiltersObserved': {'fwPorts': 1},
         'elapsedMs': 10, 'sampledPeakWorkingSetBytes': 1024, 'estimatedAllowlistedLegacyJsonBytes': 500,
         'mode': 'Standard', 'status': 'COMPLETED', 'limitState': 'WITHIN_LIMIT',
         'profilesQueryStatus': 'SUCCEEDED', 'rulesQueryStatus': 'SUCCEEDED', 'failures': {},
         'associations': {'API_ASSOCIATION_CONFIRMED': 1}, 'nativeTypeObservations': {},
         'stageTimings': {'nativeQueries': [
             {'operation': 'Ports', 'elapsedMs': 1, 'status': 'SUCCEEDED', 'returned': 1},
             {'operation': 'ReversePorts', 'elapsedMs': 2, 'status': 'SUCCEEDED', 'returned': 1}],
             'associationCheckMs': .1, 'allowlistedSizeEstimationMs': .2,
             'canonicalProcessingState': 'NOT_IMPLEMENTED_NOT_RUN'},
         'associationLedger': [{'ruleOrdinal': 0, 'source': 'fwPorts', 'method': 'AssociatedNetFirewallRule',
                               'forwardQueryIndex': 0, 'reverseQueryIndex': 1, 'outcome': 'API_ASSOCIATION_CONFIRMED'}]}
    stores = []
    for store in ('ActiveStore', 'PersistentStore'):
        saved = copy.deepcopy(m); saved['policyStore'] = store
        for query in saved['stageTimings']['nativeQueries']:
            query['policyStore'] = store
        stores.append(saved)
    return {'reportKind': 'FIREWALL_LAB_AGGREGATE', 'elevated': True, 'writerActivated': False,
            'packageDigest': 'a' * 64, 'powerShell': {'version': '5.1.22621.6133', 'edition': 'Desktop', 'processBitness': 64},
            'os': {'edition': 'SYNTHETIC', 'build': 22631, 'ubr': 0, 'displayVersion': 'SYNTHETIC',
                   'architecture': '64-bit', 'installationType': 'Client', 'status': 'COMPLETED', 'warningCount': 0},
            'authorization': {'explicitHostMatch': True}, 'storeOrder': 'ActiveFirst', 'sampleKind': 'Cold',
            'capabilities': {name: {'module': 'NetSecurity', 'moduleVersion': '2.0.0.0', 'parameters': [], 'parameterSets': []}
                             for name in SERIES.COMMANDS}, 'measurements': stores}


def make_series(phases, mutate=None):
    manifest = {'kind': 'WINSEC_FIREWALL_SERIES_1', 'packageDigest': 'a' * 64, 'samples': []}
    reports, raw_reports = {}, {}
    for i, phase in enumerate(phases):
        r = report(); r['generatedAtUtc'] = 'SYNTHETIC-' + str(i)
        r['sampleKind'] = 'Cold' if phase == 'PROCESS_COLD' else 'Warm'
        e = {'phase': phase, 'processRef': 'cold' + str(i) if phase == 'PROCESS_COLD' else 'warmProcess',
             'sessionRef': 'session', 'artifacts': {name: 'b' * 64 for name in SERIES.REQUIRED_ARTIFACTS}, 'file': str(i)+'.json'}
        if mutate:
            mutate(i, e, r)
        raw = json.dumps(r, sort_keys=True).encode('utf-8')
        sha = hashlib.sha256(raw).hexdigest(); e['sha256'] = sha
        manifest['samples'].append(e); reports[sha] = r; raw_reports[e['file']] = raw
    return manifest, reports, raw_reports


class FirewallLabSeriesTests(unittest.TestCase):
    def review(self, phases, mutate=None):
        m, reports, _ = make_series(phases, mutate)
        return SERIES.summarize(m, reports, {'properties': []}, {'groups': []})

    def test_cold_and_warmup_are_separate_and_p95_needs_twenty(self):
        result = self.review(['PROCESS_COLD', 'WARMUP'] + ['SESSION_WARM'] * 20)
        self.assertEqual(len(result['excluded']), 1)
        self.assertEqual(len(result['cells']), 4)
        for cell in result['cells']:
            metric = cell['metrics']['elapsedMs']
            self.assertEqual(metric['n'], 20 if cell['phase'] == 'SESSION_WARM' else 1)
            self.assertEqual(metric['p95'], 10 if cell['phase'] == 'SESSION_WARM' else None)
            self.assertTrue(all(value is None for value in cell['canonicalStageMs'].values()))
        self.assertFalse(result['writerReady']); self.assertEqual(result['windowsValidated'], 0)

    def test_percentile_uses_nearest_rank_and_preserves_zero(self):
        result = SERIES.stats(list(range(20)))
        self.assertEqual(result, {'n': 20, 'median': 9.5, 'min': 0, 'max': 19, 'p95': 18})
        self.assertIsNone(SERIES.stats(list(range(19)))['p95'])

    def test_orders_are_not_pooled_to_reach_twenty(self):
        def mutate(i, e, r):
            if i % 2:
                r['storeOrder'] = 'PersistentFirst'; r['measurements'].reverse()
        result = self.review(['WARMUP'] + ['SESSION_WARM'] * 20, mutate)
        self.assertEqual(len(result['cells']), 4)
        self.assertTrue(all(c['metrics']['elapsedMs']['n'] == 10 for c in result['cells']))
        self.assertTrue(all(c['metrics']['elapsedMs']['p95'] is None for c in result['cells']))

    def test_context_population_and_code_drift_create_separate_cells(self):
        for variant in ('os', 'artifacts', 'population', 'workload'):
            def mutate(i, e, r):
                if i == 1:
                    if variant == 'os': r['os']['ubr'] = 1
                    if variant == 'artifacts': e['artifacts']['probe'] = 'c' * 64
                    if variant == 'population':
                        for m in r['measurements']: m['profilesObserved'] = 2
                    if variant == 'workload':
                        for m in r['measurements']:
                            m['stageTimings']['nativeQueries'].append({'operation':'Profiles', 'elapsedMs':0,
                                'returned':3, 'status':'SUCCEEDED', 'policyStore':m['policyStore']})
            with self.subTest(variant=variant):
                self.assertEqual(len(self.review(['PROCESS_COLD'] * 2, mutate)['cells']), 4)

    def test_null_context_is_not_silently_replaced_with_zero(self):
        def mutate(i, e, r): r['os']['ubr'] = None
        result = self.review(['PROCESS_COLD'], mutate)
        self.assertEqual(result['cells'], [])
        self.assertIn('INCOMPLETE_OR_PARTIAL_CONTEXT', result['excluded'][0]['reasons'])

    def test_failed_samples_remain_visible_and_never_enter_statistics(self):
        def mutate(i, e, r):
            m = r['measurements'][0]; m['status'] = 'ERROR'; m['failures'] = {'fwRules:FAILED':1}
        result = self.review(['PROCESS_COLD'], mutate)
        self.assertEqual(result['cells'], [])
        self.assertIn('QUERY_ERROR_OR_TIMEOUT', result['excluded'][0]['reasons'])

    def test_warm_session_requires_successful_matching_warmup(self):
        for phases in (['SESSION_WARM'], ['WARMUP', 'SESSION_WARM']):
            def mutate(i, e, r):
                if i: e['artifacts']['probe'] = 'c' * 64
            with self.subTest(phases=phases), self.assertRaisesRegex(ValueError, 'warmup'):
                self.review(phases, mutate)

    def test_process_and_sample_identity_cannot_inflate_counts(self):
        m, reports, _ = make_series(['PROCESS_COLD'])
        m['samples'] *= 2
        with self.assertRaisesRegex(ValueError, 'Duplicate report'):
            SERIES.summarize(m, reports, {'properties': []}, {'groups': []})
        def mutate(i, e, r): e['processRef'] = 'same'
        with self.assertRaisesRegex(ValueError, 'new process'):
            self.review(['PROCESS_COLD'] * 2, mutate)
        with self.assertRaisesRegex(ValueError, 'identity mismatch'):
            self.review(['PROCESS_COLD', 'WARMUP'], mutate)

    def test_summary_requires_fixed_hashes_and_recorded_order(self):
        for variant in ('missing-hash', 'package', 'order', 'phase', 'summary'):
            def mutate(i, e, r):
                if variant == 'missing-hash': del e['artifacts']['probe']
                if variant == 'package': r['packageDigest'] = 'b' * 64
                if variant == 'order': r['storeOrder'] = 'PersistentFirst'
                if variant == 'phase': r['sampleKind'] = 'Warm'
                if variant == 'summary': r['measurements'][0]['associations']['API_ASSOCIATION_CONFIRMED'] = 2
            with self.subTest(variant=variant), self.assertRaises(ValueError):
                self.review(['PROCESS_COLD'], mutate)

    def test_external_reports_are_hashed_before_offline_review(self):
        m, _, raw = make_series(['PROCESS_COLD'])
        with tempfile.TemporaryDirectory(prefix='winsec-lab-series-') as directory:
            root = Path(directory); path = root / 'manifest.json'
            path.write_text(json.dumps(m), encoding='utf-8')
            for name, data in raw.items(): (root/name).write_bytes(data)
            loaded, reports = SERIES.load_series(path)
            self.assertEqual(len(reports), 1); self.assertEqual(loaded, m)
            (root/'0.json').write_text('{}', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'): SERIES.load_series(path)
            m['samples'][0]['file'] = '../outside.json'; path.write_text(json.dumps(m), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'plain JSON filename'): SERIES.load_series(path)
        with self.assertRaisesRegex(ValueError, 'outside'): SERIES.load_series(ROOT/'manifest.json')

    def test_json_duplicates_and_nonfinite_values_fail_before_analysis(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.assertRaises(ValueError): SERIES.strict_load(raw)

    def test_cli_generates_summary_without_private_docs_or_native_queries(self):
        fixture_spec = importlib.util.spec_from_file_location('package_fixture', ROOT / 'tests/test_evidence_package.py')
        fixture = importlib.util.module_from_spec(fixture_spec); fixture_spec.loader.exec_module(fixture)
        case = fixture.EvidencePackageTests(); case.setUp()
        try:
            fixture.package.write(case.root / 'legacy-layouts.json', {'WindowsFirewall': {'groups': []}})
            fixture.package.build(case.root, '0.1.0')
            package_sha = hashlib.sha256((case.root / 'release.json').read_bytes()).hexdigest()
            def mutate(i, e, r): r['packageDigest'] = package_sha
            m, _, raw = make_series(['PROCESS_COLD'], mutate); m['packageDigest'] = package_sha
            manifest = case.root/'series.json'; manifest.write_text(json.dumps(m), encoding='utf-8')
            for name, data in raw.items(): (case.root/name).write_bytes(data)
            output = case.root/'review'
            command = [sys.executable, str(ROOT/'tools/summarize_firewall_lab_series.py'),
                       '--manifest', str(manifest), '--package', str(case.root), '--output', str(output)]
            result = subprocess.run(command, capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            saved = json.loads((output/'SERIES.json').read_text(encoding='utf-8'))
            self.assertEqual(len(saved['cells']), 2); self.assertFalse(saved['newNativeQueriesPerformed'])
            self.assertTrue((output/'REPORT.md').is_file())
            # Create-only output: repeat execution cannot overwrite a previous review.
            self.assertNotEqual(subprocess.run(command, capture_output=True, timeout=20).returncode, 0)
        finally:
            case.doCleanups()


if __name__ == '__main__':
    unittest.main()
