import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('evidence_package', ROOT / 'tools/evidence_package.py')
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)


class EvidencePackageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='winsec-package-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        package.write(self.root / 'metadata.json', {
            'normalizers': {'scalar/v1': {}}, 'compatibilityProfiles': {'windows11': {}},
            'validationPlans': {'structural/v1': {}},
        })
        package.write(self.root / 'sources.json', {'sources': {
            'rules': {'nativeProperties': ['Name']},
        }})
        package.write(self.root / 'schemas/common.schema.json', {
            '$defs': {name: {'type': 'object'} for name in
                      ['envelope', 'dataset', 'binding', 'fieldStates', 'extensions']},
        })
        package.write(self.root / 'schemas/property-catalog.schema.json', {'type': 'object'})
        self.catalog_path = self.root / 'catalogs/WindowsFirewall.json'
        package.write(self.catalog_path, {
            'collectorId': 'WindowsFirewall', 'domain': 'SystemSecurity',
            'contractVersion': '2.0.0', 'topicRefs': ['EVD-SYNTHETIC'],
            'compatibilityRef': 'windows11',
            'properties': [{
                'id': 'windows.firewall.rule.name', 'collectorId': 'WindowsFirewall',
                'datasetPointer': '/data/rules/items', 'valuePointer': '/key',
                'valueSchema': {'type': 'string'}, 'topicRefs': ['EVD-SYNTHETIC'],
                'normalizerRef': 'scalar/v1', 'compatibilityRef': 'windows11',
                'validationPlanRefs': ['structural/v1'],
                'sources': [{'definitionId': 'rules', 'nativeProperties': ['Name']}],
            }], 'legacyRemainder': [],
        })

    def test_generation_is_deterministic_and_checked(self):
        first = package.build(self.root, '0.1.0')
        second = package.build(self.root, '0.1.0')
        self.assertEqual(first['digest'], second['digest'])
        self.assertTrue(package.check(self.root)['valid'])

    def test_schema_drift_is_rejected_even_with_matching_hash(self):
        package.build(self.root, '0.1.0')
        path = self.root / 'schemas/WindowsFirewall.schema.json'
        schema = package.load(path)
        schema['title'] = 'manually changed'
        package.write(path, schema)
        release = package.load(self.root / 'release.json')
        release['files']['schemas/WindowsFirewall.schema.json'] = package.sha(path)
        package.write(self.root / 'release.json', release)
        with self.assertRaisesRegex(ValueError, 'schema drift'):
            package.check(self.root)

    def test_duplicate_ids_are_rejected(self):
        catalog = package.load(self.catalog_path)
        catalog['properties'].append(catalog['properties'][0])
        package.write(self.catalog_path, catalog)
        with self.assertRaisesRegex(ValueError, 'Duplicate property'):
            package.build(self.root, '0.1.0')

    def test_unknown_native_property_is_rejected(self):
        catalog = package.load(self.catalog_path)
        catalog['properties'][0]['sources'][0]['nativeProperties'] = ['Password']
        package.write(self.catalog_path, catalog)
        with self.assertRaisesRegex(ValueError, 'Unknown native'):
            package.build(self.root, '0.1.0')

    def test_normalized_value_cannot_also_be_remainder(self):
        catalog = package.load(self.catalog_path)
        catalog['legacyRemainder'] = [{'sourceId': 'rules', 'nativeProperty': 'Name'}]
        package.write(self.catalog_path, catalog)
        with self.assertRaisesRegex(ValueError, 'duplicates normalized'):
            package.build(self.root, '0.1.0')

    def test_hash_and_reference_failures_are_rejected(self):
        package.build(self.root, '0.1.0')
        package.write(self.root / 'metadata.json', {'changed': True})
        with self.assertRaises((ValueError, KeyError)):
            package.check(self.root)

    def test_duplicate_json_keys_are_rejected(self):
        path = self.root / 'duplicate.json'
        path.write_text('{"id":1,"id":2}', encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'Duplicate JSON'):
            package.load(path)

    def test_published_package_cannot_be_rebuilt_in_place(self):
        package.build(self.root, '0.1.0')
        release = package.load(self.root / 'release.json')
        release['state'] = 'PUBLISHED'
        package.write(self.root / 'release.json', release)
        before = package.sha(self.root / 'schemas/WindowsFirewall.schema.json')
        with self.assertRaisesRegex(ValueError, 'immutable'):
            package.build(self.root, '0.2.0')
        self.assertEqual(before, package.sha(self.root / 'schemas/WindowsFirewall.schema.json'))

    def test_compatibility_document_drift_is_rejected(self):
        package.build(self.root, '0.1.0')
        (self.root / 'COMPATIBILITY.generated.md').write_text('SYNTHETIC drift', encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'documentation drift'):
            package.check(self.root)

    def test_invalid_json_schema_type_cannot_be_built(self):
        catalog = package.load(self.catalog_path)
        catalog['properties'][0]['valueSchema'] = {'type': 'not-a-json-type'}
        package.write(self.catalog_path, catalog)
        with self.assertRaisesRegex(ValueError, 'Invalid schema type'):
            package.build(self.root, '0.1.0')
