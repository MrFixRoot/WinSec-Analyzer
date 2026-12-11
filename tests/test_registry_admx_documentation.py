import hashlib
import importlib.util
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('registry_admx_documentation', ROOT/'tools/registry_admx_documentation.py')
DOC = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(DOC)


def policy(name='SyntheticPolicy', scope='Machine', key=r'SOFTWARE\Synthetic', value='SyntheticValue',
           enabled='<decimal value="1"/>', extra=''):
    return (f'<policy name="{name}" class="{scope}" key="{key}" valueName="{value}">'
            '<supportedOn ref="windows:SYNTHETIC_REFERENCE"/>'
            f'<enabledValue>{enabled}</enabledValue><disabledValue><decimal value="0"/></disabledValue>'
            f'{extra}</policy>')


def document(policies=None):
    return (f'<policyDefinitions xmlns="{DOC.NAMESPACE}" revision="1.0" schemaVersion="1.0">'
            f'<policies>{policy() if policies is None else policies}</policies></policyDefinitions>').encode()


def model(path=r'HKLM:\SOFTWARE\Synthetic', name='SyntheticValue'):
    return {'sources':[{'id':'source', 'path':path}],
            'properties':[{'id':'synthetic.property', 'sourceRef':'source', 'nativeProperty':name}]}


class AdmxDocumentationTests(unittest.TestCase):
    def test_exact_binding_is_documentary_not_registry_kind_or_availability(self):
        row = DOC.declarations(document())[0]
        self.assertEqual(row['path'], r'HKLM\SOFTWARE\Synthetic')
        self.assertEqual(row['nativeProperty'], 'SyntheticValue')
        self.assertEqual(row['declaredPolicyStates']['enabledValue'], {'literalType':'ADMX_UNSIGNED_INT', 'value':'1'})
        self.assertEqual(row['supportedOnRef'], 'windows:SYNTHETIC_REFERENCE')
        self.assertIsNone(row['registryKind'])
        self.assertIn('NOT_REGISTRY_KIND_OR_EXHAUSTIVE_DOMAIN_OR_NATIVE', row['proofScope'])

    def test_scope_is_explicit_and_both_preserves_two_distinct_hives(self):
        rows = DOC.declarations(document(policy(scope='Both')))
        self.assertEqual([row['path'].split('\\')[0] for row in rows], ['HKLM','HKCU'])
        for scope, hive in [('Machine','HKLM'),('User','HKCU')]:
            with self.subTest(scope=scope):
                self.assertTrue(DOC.declarations(document(policy(scope=scope)))[0]['path'].startswith(hive+'\\'))
        with self.assertRaises(ValueError):
            DOC.declarations(document(policy(scope='Unknown')))

    def test_matching_rejects_homonyms_prefixes_and_user_hive(self):
        rows = DOC.declarations(document(policy()))
        self.assertEqual(len(DOC.match_catalog(model(), rows)['synthetic.property']), 1)
        for path, name in [(r'HKCU:\SOFTWARE\Synthetic','SyntheticValue'),
                           (r'HKLM:\SOFTWARE\Other','SyntheticValue'),
                           (r'HKLM:\SOFTWARE\Synthetic','SyntheticValueSuffix')]:
            with self.subTest(path=path, name=name):
                self.assertEqual(DOC.match_catalog(model(path,name), rows)['synthetic.property'], [])

    def test_machine_and_user_policy_versions_do_not_conflict(self):
        rows = DOC.declarations(document(policy(name='One')+policy(name='Two',scope='User',enabled='<decimal value="2"/>')))
        match = DOC.match_catalog(model(), rows)['synthetic.property']
        self.assertEqual(len(match), 1)
        self.assertEqual(match[0]['policyId'], 'One')

    def test_conflicting_same_hive_literals_fail_closed(self):
        rows = DOC.declarations(document(policy(name='One')+policy(name='Two',enabled='<decimal value="2"/>')))
        with self.assertRaises(ValueError):
            DOC.match_catalog(model(), rows)

    def test_unsigned_value_bounds_are_not_decimal_element_defaults(self):
        for text, expected in [('0','0'),('00001','1'),('4294967295','4294967295')]:
            with self.subTest(text=text):
                row = DOC.declarations(document(policy(enabled=f'<decimal value="{text}"/>')))[0]
                self.assertEqual(row['declaredPolicyStates']['enabledValue']['value'], expected)
        for text in ['4294967296','-1','1.0','0x01','١','1e2',' 1']:
            with self.subTest(text=text), self.assertRaises(ValueError):
                DOC.declarations(document(policy(enabled=f'<decimal value="{text}"/>')))

    def test_literal_and_input_element_cannot_be_confused(self):
        for node in ['<decimal id="Input" valueName="SyntheticValue" storeAsText="true"/>',
                     '<decimal value="1" storeAsText="true"/>', '<decimal value="1">2</decimal>']:
            with self.subTest(node=node), self.assertRaises(ValueError):
                DOC.declarations(document(policy(enabled=node)))
        # An input for a DIFFERENT property never leaks into the owning policy's literal proof.
        extra = '<elements><decimal id="Input" valueName="OtherValue" storeAsText="true"/></elements>'
        row = DOC.declarations(document(policy(extra=extra)))[0]
        self.assertEqual(row['declaredPolicyStates']['enabledValue']['literalType'], 'ADMX_UNSIGNED_INT')
        self.assertIsNone(row['registryKind'])

    def test_empty_string_and_delete_preserve_different_meanings(self):
        rows = [DOC.declarations(document(policy(enabled=node)))[0] for node in ['<string/>','<delete/>']]
        self.assertEqual(rows[0]['declaredPolicyStates']['enabledValue'], {'literalType':'ADMX_STRING','value':''})
        self.assertEqual(rows[1]['declaredPolicyStates']['enabledValue'], {'literalType':'ADMX_DELETE','value':None})
        for node in ['<longDecimal value="1"/>','<value><decimal value="1"/></value>',
                     '<string unexpected="1"/>','<delete>not-empty</delete>',
                     '<decimal value="1"/><decimal value="2"/>']:
            with self.subTest(node=node), self.assertRaises(ValueError):
                DOC.declarations(document(policy(enabled=node)))

    def test_duplicate_ids_and_duplicate_states_rejected(self):
        for policies in [policy()+policy(), policy(extra='<enabledValue><decimal value="2"/></enabledValue>'),
                         policy(extra='<supportedOn ref="Other"/>')]:
            with self.subTest(policies=policies), self.assertRaises(ValueError):
                DOC.declarations(document(policies))

    def test_relative_keys_required(self):
        for key in ['', r'\SOFTWARE\Synthetic', r'HKLM\SOFTWARE\Synthetic', r'HKEY_LOCAL_MACHINE\SOFTWARE\Synthetic', 'HKLM:Something']:
            with self.subTest(key=key), self.assertRaises(ValueError):
                DOC.declarations(document(policy(key=key)))

    def test_no_implicit_states_or_element_only_bindings_inferred(self):
        raw = document().replace(b'<enabledValue><decimal value="1"/></enabledValue>', b'').replace(
            b'<disabledValue><decimal value="0"/></disabledValue>', b'')
        self.assertEqual(DOC.declarations(raw)[0]['declaredPolicyStates'], {})
        self.assertEqual(DOC.declarations(raw.replace(b' valueName="SyntheticValue"', b'')), [])

    def test_unicode_homonyms_and_mixed_literal_text_are_not_proofs(self):
        self.assertEqual(DOC.declarations(document(policy(value='\u212aey'))), [])
        for text in ['unexpected<decimal value="1"/>', '<decimal value="1"/>unexpected']:
            with self.subTest(text=text), self.assertRaises(ValueError):
                DOC.declarations(document(policy(enabled=text)))
        with self.assertRaises(ValueError):
            DOC.declarations(document().decode().encode('utf-16-le'))

    def test_xml_limits_namespaces_and_entities(self):
        bad = [b'x'*(1024*1024+1), document().replace(DOC.NAMESPACE.encode(), b'urn:foreign'),
               document().replace(b'schemaVersion="1.0"', b'schemaVersion="2.0"'),
               b'<!DOCTYPE x [<!ENTITY injected "1">]>'+document(),
               document().replace(b'</policies>', b'</policies><policies/>'),
               document().replace(b'<policies>', b'<policies>' + b'<a>'*34).replace(b'</policies>', b'</a>'*34+b'</policies>')]
        for raw in bad:
            with self.subTest(size=len(raw)), self.assertRaises((ValueError, UnicodeError)):
                DOC.declarations(raw)
        encoded = document().decode().encode('utf-16')
        self.assertEqual(DOC.declarations(encoded), DOC.declarations(document()))
        with self.assertRaises(ValueError):
            DOC.declarations(('<!DOCTYPE x>'+document().decode()).encode('utf-16'))

    def test_archive_pin_is_checked_before_process_or_temporary_files(self):
        with patch.object(DOC.subprocess, 'run') as run, patch.object(DOC.tempfile, 'TemporaryDirectory') as temp:
            with self.assertRaises(ValueError):
                DOC.archive_members(b'SYNTHETIC_NOT_AN_MSI', 'does-not-exist')
            run.assert_not_called(); temp.assert_not_called()

    def test_archive_reader_only_streams_fixed_members_and_cleans_temporary_files(self):
        raw = b'SYNTHETIC_ARCHIVE_NOT_EXECUTABLE'; member = document(); seen = []
        def read_member(args, **kwargs):
            self.assertEqual(args[1:3], ['e','-so'])
            self.assertEqual(args[-1], 'synthetic.admx')
            self.assertEqual(Path(args[-2]).read_bytes(), raw)
            self.assertNotIn('shell', kwargs)
            self.assertEqual(kwargs['timeout'], 30)
            seen.append(Path(kwargs['cwd']))
            return SimpleNamespace(stdout=member)
        with tempfile.TemporaryDirectory(prefix='winsec-admx-test-') as directory:
            executable = Path(directory)/'archive-reader'; executable.touch()
            with patch.object(DOC,'SIZE',len(raw)), patch.object(DOC,'SHA256',hashlib.sha256(raw).hexdigest()), \
                 patch.dict(DOC.MEMBERS, {'synthetic.admx':hashlib.sha256(member).hexdigest()}, clear=True), \
                 patch.object(DOC.subprocess,'run',side_effect=read_member):
                self.assertEqual(DOC.archive_members(raw,executable), {'synthetic.admx':member})
        self.assertEqual(len(seen),1)
        self.assertFalse(seen[0].exists())

    def test_member_integrity_failure_still_cleans_temporary_directory(self):
        raw = b'SYNTHETIC'; seen = []
        def corrupt(args, **kwargs):
            seen.append(Path(kwargs['cwd']))
            return SimpleNamespace(stdout=b'CORRUPT')
        with tempfile.TemporaryDirectory(prefix='winsec-admx-test-') as directory:
            executable = Path(directory)/'archive-reader'; executable.touch()
            with patch.object(DOC,'SIZE',len(raw)), patch.object(DOC,'SHA256',hashlib.sha256(raw).hexdigest()), \
                 patch.dict(DOC.MEMBERS, {'synthetic.admx':'0'*64}, clear=True), \
                 patch.object(DOC.subprocess,'run',side_effect=corrupt), self.assertRaises(ValueError):
                DOC.archive_members(raw,executable)
        self.assertFalse(seen[0].exists())


if __name__ == '__main__':
    unittest.main()
