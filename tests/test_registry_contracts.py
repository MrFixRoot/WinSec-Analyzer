import copy
import hashlib
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

try:
    import jsonschema
except ImportError:
    jsonschema = None

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('registry_contracts', ROOT / 'tools/registry_contracts.py')
REGISTRY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REGISTRY)


class RegistryContractTests(unittest.TestCase):
    def test_properties_bind_all_existing_values_to_nine_sources(self):
        model = REGISTRY.load_definitions()
        self.assertEqual({c: sum(p['collector'] == c for p in model['properties']) for c in REGISTRY.COLLECTORS},
                         {'UAC': 10, 'SystemHardening': 15, 'SmartScreen': 5})
        for prop in model['properties']:
            self.assertIn(prop['typeModelRef'], model['typeModels'])
            self.assertIn(prop['compatibilityRef'], model['compatibilityProfiles'])
            self.assertIn(prop['validationRef'], model['validationProfiles'])
            self.assertEqual(prop['development']['validation'], 'NATIVE_NOT_RUN')
            self.assertNotIn('PASS', prop['admittedValues'].values())

    def test_proposal_is_deterministic_and_cannot_be_rebuilt_or_drift(self):
        with tempfile.TemporaryDirectory(prefix='winsec-registry-contract-') as tmp:
            one, two = Path(tmp) / 'one', Path(tmp) / 'two'
            self.assertEqual(REGISTRY.build(one), REGISTRY.build(two))
            with self.assertRaises(ValueError):
                REGISTRY.build(one)
            path = one / 'schemas/UAC.schema.json'
            value = json.loads(path.read_text(encoding='utf8'))
            value['properties']['kind']['const'] = '3'
            path.write_text(json.dumps(value), encoding='utf8')
            with self.assertRaises(ValueError):
                REGISTRY.check(one)

    def test_builder_rejects_nested_output_in_evidence_package(self):
        with tempfile.TemporaryDirectory(prefix='winsec-registry-immutable-') as tmp:
            root = Path(tmp)
            (root / 'release.json').write_text('{}', encoding='utf8')
            with self.assertRaises(ValueError):
                REGISTRY.build(root / 'nested')
            self.assertFalse((root / 'nested').exists())

    @unittest.skipUnless(jsonschema, 'Optional full JSON Schema validator is unavailable')
    def test_full_schemas_absence_and_negative_shapes(self):
        model = REGISTRY.load_definitions()
        for collector in REGISTRY.COLLECTORS:
            with self.subTest(collector=collector):
                schema = REGISTRY.schema(collector)
                jsonschema.Draft202012Validator.check_schema(schema)
                doc = dict(kind='WINSEC_REGISTRY_PILOT_1', contractVersion=model['version'],
                           state='EXPERIMENTAL_NOT_A_SNAPSHOT', collector=collector, runId='SYNTHETIC',
                           definitionsSha256=hashlib.sha256(REGISTRY.DEFINITIONS.read_bytes()).hexdigest(),
                           status='COMPLETED', os=dict(family='Windows11', productType=1, build=26100,
                                                      displayVersion=None, ubr=None, installationType=None),
                           representations={}, sourceRuns={}, datasets={})
                for source in (s for s in model['sources'] if s['collector'] == collector):
                    doc['sourceRuns'][source['id']] = dict(definitionRef=source['id'], runId='SYNTHETIC',
                        scope='MACHINE', registryView='Registry64', keyPresence='ABSENT', status='COMPLETED',
                        warnings=[], provenance='SYNTHETIC_DECLARATION_ONLY')
                    states = {p['id']: dict(availability='ABSENT', quality='UNKNOWN', reason='KEY_NOT_PRESENT')
                              for p in model['properties'] if p['sourceRef'] == source['id']}
                    doc['datasets'][source['id']] = dict(sourceRef=source['id'], values={}, fieldStates=states)
                jsonschema.validate(doc, schema)
                for field, value in [('kind', '3'), ('collector', 'WindowsFirewall'), ('unexpected', 'secret')]:
                    bad = copy.deepcopy(doc)
                    bad[field] = value
                    with self.assertRaises(jsonschema.ValidationError):
                        jsonschema.validate(bad, schema)
                bad = copy.deepcopy(doc)
                bad['os']['ubr'] = '0'
                with self.assertRaises(jsonschema.ValidationError):
                    jsonschema.validate(bad, schema)


if __name__ == '__main__':
    unittest.main()
