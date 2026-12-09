import importlib.util
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('v3_package', ROOT / 'tools/evidence_package_v3.py')
V3 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V3)
V2 = V3.V2


class V3PackageTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='winsec-v3-package-')
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name) / 'base'
        self.output = Path(self.temporary.name) / 'new'
        V2.write(self.base / 'metadata.json', {'normalizers': {'scalar/v1': {}},
            'compatibilityProfiles': {'windows11': {}}, 'validationPlans': {'structural/v1': {}}})
        V2.write(self.base / 'sources.json', {'sources': {'fwRules': {'nativeProperties': ['Name']}}})
        defs = {name: {'type': 'object', 'properties': {}, 'required': []}
                for name in ['envelope', 'dataset', 'binding', 'fieldStates', 'extensions', 'sourceRun', 'fieldException']}
        V2.write(self.base / 'schemas/common.schema.json', {'$defs': defs})
        V2.write(self.base / 'schemas/property-catalog.schema.json', {'type': 'object', 'properties': {},
                 'required': [], '$defs': {'property': {'properties': {}, 'required': []}}})
        V2.write(self.base / 'schemas/manifest-context.schema.json', {'type': 'object'})
        V2.write(self.base / 'legacy-layouts.json', {'WindowsFirewall': {'projectionBlockers': [], 'groups': [
            {'sourceId': 'fwRules', 'dataset': 'rules', 'target': 'rules', 'shape': 'ARRAY', 'fields': {
                'Name': {'kind': 'PROPERTY', 'propertyId': 'windows.firewall.rule.name', 'dataset': 'rules'}}}]}})
        V2.write(self.base / 'catalogs/WindowsFirewall.json', {'collectorId': 'WindowsFirewall', 'domain': 'SystemSecurity',
            'contractVersion': '2.0.0', 'topicRefs': ['EVD-SYNTHETIC'], 'compatibilityRef': 'windows11',
            'properties': [{'id': 'windows.firewall.rule.name', 'collectorId': 'WindowsFirewall',
                'datasetPointer': '/data/rules/items', 'valuePointer': '/key', 'valueSchema': {'type': 'string'},
                'topicRefs': ['EVD-SYNTHETIC'], 'normalizerRef': 'scalar/v1', 'compatibilityRef': 'windows11',
                'validationPlanRefs': ['structural/v1'], 'sources': [{'definitionId': 'fwRules', 'nativeProperties': ['Name']}]}],
            'legacyRemainder': []})
        V2.build(self.base, '0.1.0')

    def test_new_package_preserves_base_bytes(self):
        hashes = {p.relative_to(self.base): V2.sha(p) for p in self.base.rglob('*') if p.is_file()}
        result = V3.build(self.base, self.output)
        self.assertTrue(result['valid'])
        self.assertFalse(result['writerEnabled'])
        self.assertEqual(result['evidenceVersion'], '3')
        self.assertEqual(hashes, {p.relative_to(self.base): V2.sha(p) for p in self.base.rglob('*') if p.is_file()})

    def test_no_overwrite_or_rebuild_inside_base(self):
        with self.assertRaisesRegex(ValueError, 'new package directory'):
            V3.build(self.base, self.base / 'child')
        V3.build(self.base, self.output)
        before = V2.sha(self.output / 'release.json')
        with self.assertRaisesRegex(ValueError, 'new package directory'):
            V3.build(self.base, self.output)
        self.assertEqual(before, V2.sha(self.output / 'release.json'))

    def test_parent_segments_cannot_place_output_inside_base(self):
        output = self.base / '..' / self.base.name / 'child'
        with self.assertRaisesRegex(ValueError, 'new package directory'):
            V3.build(self.base, output)
        self.assertFalse((self.base / 'child').exists())

    def test_hash_mismatch_rejected(self):
        V3.build(self.base, self.output)
        V2.write(self.output / 'metadata.json', {})
        with self.assertRaisesRegex(ValueError, 'hash mismatch'):
            V3.check(self.output)

    def test_rehashed_schema_drift_rejected(self):
        V3.build(self.base, self.output)
        file = self.output / 'schemas/WindowsFirewall.schema.json'
        schema = V2.load(file); schema['title'] = 'DRIFT'; V2.write(file, schema)
        release = V2.load(self.output / 'release.json'); release['files'][file.relative_to(self.output).as_posix()] = V2.sha(file)
        V2.write(self.output / 'release.json', release)
        with self.assertRaisesRegex(ValueError, 'schema drift'):
            V3.check(self.output)

    def test_release_path_escape_rejected(self):
        V3.build(self.base, self.output)
        release = V2.load(self.output / 'release.json'); release['files']['../escape.json'] = '0' * 64
        V2.write(self.output / 'release.json', release)
        with self.assertRaisesRegex(ValueError, 'Unsafe package path'):
            V3.check(self.output)

    def test_writer_enable_claim_rejected(self):
        V3.build(self.base, self.output)
        file = self.output / 'metadata.json'; metadata = V2.load(file); metadata['canonicalWriterEnabled'] = True
        V2.write(file, metadata)
        release = V2.load(self.output / 'release.json'); release['files']['metadata.json'] = V2.sha(file)
        V2.write(self.output / 'release.json', release)
        with self.assertRaisesRegex(ValueError, 'cannot enable a writer'):
            V3.check(self.output)
