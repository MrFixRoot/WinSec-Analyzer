import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('configuration_documentation', ROOT/'tools/registry_configuration_documentation.py')
DOC = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(DOC)
PREFIX = 'SYNTHETIC/GPOs/{SYNTHETIC}/DomainSysvol/GPO/'
KEY = r'Software\Synthetic'


def pol(name='SyntheticValue', kind=4, data=b'\0'*4, key=KEY):
    text = lambda v: v.encode('utf-16-le')+b'\0\0'
    return (b'PReg\x01\0\0\0'+b'[\0'+text(key)+b';\0'+text(name)+b';\0'+struct.pack('<I',kind)+
            b';\0'+struct.pack('<I',len(data))+b';\0'+data+b']\0')


def inf(lines):
    return b'\xff\xfe'+('[Unicode]\nUnicode=yes\n[Registry Values]\n'+'\n'.join(lines)).encode('utf-16-le')


def archive(entries):
    result=io.BytesIO()
    with zipfile.ZipFile(result,'w') as stream:
        for name, data in entries.items(): stream.writestr(name,data)
    raw=result.getvalue()
    return raw, hashlib.sha256(raw).hexdigest()


class RegistryConfigurationDocumentationTests(unittest.TestCase):
    def model(self, path=r'HKLM:\Software\Synthetic', name='SyntheticValue'):
        return {'sources':[{'id':'synthetic','path':path}],
                'properties':[{'id':'windows.synthetic.value','sourceRef':'synthetic','nativeProperty':name}]}

    def test_inf_retains_only_explicit_type_and_binding_not_assignment(self):
        rows=DOC.inf_declarations(inf([r'MACHINE\Software\Synthetic\SyntheticValue=4,123']))
        self.assertEqual(rows[0]['registryKind'],'DWord'); self.assertEqual(rows[0]['line'],4)
        self.assertEqual(rows[0]['path'],r'HKLM\Software\Synthetic')
        self.assertNotIn('123',json.dumps(rows)); self.assertNotIn('value',rows[0])

    def test_inf_csp_types_and_other_sections_do_not_become_registry_types(self):
        for value in ('int','chr','11'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                DOC.inf_declarations(inf([r'MACHINE\Software\Synthetic\SyntheticValue='+value+',1']))
        self.assertEqual(DOC.inf_declarations(inf(['[Other]',r'MACHINE\Software\Synthetic\SyntheticValue=4,1'])),[])
        with self.assertRaises(ValueError): DOC.inf_declarations(b'not a UTF16 template')

    def test_pol_hive_is_explicit_and_key_only_is_not_a_value_declaration(self):
        rows=DOC.pol_declarations(pol(),'HKCU')
        self.assertEqual(rows[0]['path'],r'HKCU\Software\Synthetic')
        self.assertEqual(DOC.match_catalog(self.model(),rows)['windows.synthetic.value'],[])
        self.assertEqual(DOC.pol_declarations(pol(data=b''),'HKLM'),[])
        self.assertEqual(DOC.pol_declarations(pol(kind=0),'HKLM'),[])
        with self.assertRaises(ValueError): DOC.pol_declarations(pol(),None)

    def test_pol_validates_type_size_delimiters_and_version(self):
        for raw in (pol(kind=4,data=b'\0'), pol(kind=11,data=b'\0'*4), pol()[:-1],
                    pol().replace(b'PReg\x01',b'PReg\x02',1), pol(kind=99), pol(kind=6),
                    pol(name='X'*260), pol(kind=3,data=b'X'*65536), pol(key=r'HKLM\Software\Synthetic')):
            with self.subTest(raw=raw), self.assertRaises(ValueError): DOC.pol_declarations(raw,'HKLM')

    def test_policy_payload_is_never_exported_or_expanded(self):
        forbidden='SYNTHETIC_LITERAL_DO_NOT_EXPORT'
        for kind in (1,2,7):
            rows=DOC.pol_declarations(pol(kind=kind,data=(forbidden+'\0\0').encode('utf-16-le')),'HKLM')
            self.assertEqual(rows[0]['registryKind'],DOC.KINDS[kind])
            self.assertNotIn(forbidden,json.dumps(rows))
        with self.assertRaises(ValueError): DOC.pol_declarations(pol(kind=1,data=b'bad'),'HKLM')
        with self.assertRaises(ValueError): DOC.pol_declarations(pol(kind=7,data=b'x\0\0\0'),'HKLM')

    def test_special_delete_and_security_operations_are_not_properties(self):
        for name in ('**DeleteValues','**Del.SyntheticValue','**SecureKey',''):
            self.assertEqual(DOC.pol_declarations(pol(name=name),'HKLM'),[])

    def test_duplicate_and_conflicting_type_declarations_fail_closed(self):
        raw=pol()+pol()[8:]
        with self.assertRaisesRegex(ValueError,'duplicate'): DOC.pol_declarations(raw,'HKLM')
        with self.assertRaisesRegex(ValueError,'duplicate'):
            DOC.inf_declarations(inf([r'MACHINE\Software\Synthetic\SyntheticValue=4,1']*2))
        rows=DOC.pol_declarations(pol(),'HKLM')+DOC.pol_declarations(pol(kind=1,data=b'x\0\0\0'),'HKLM')
        with self.assertRaisesRegex(ValueError,'Conflicting'): DOC.match_catalog(self.model(),rows)

    def test_member_hive_and_hashes_trace_exact_documents(self):
        name=PREFIX+'Machine/registry.pol';raw,sha=archive({name:pol(),PREFIX+'User/registry.pol':pol()})
        rows,members=DOC.archive_declarations(raw,sha)
        self.assertEqual(len(rows),2);self.assertEqual(len(members),2)
        matches=DOC.match_catalog(self.model(),rows)['windows.synthetic.value']
        self.assertEqual(len(matches),1);self.assertEqual(matches[0]['member'],name)
        self.assertEqual(matches[0]['memberSha256'],hashlib.sha256(pol()).hexdigest())
        self.assertEqual(matches[0]['recordOffset'],8)

    def test_exact_paths_and_names_prevent_prefix_and_cross_binding_inference(self):
        rows=DOC.pol_declarations(pol(name='SyntheticValueSuffix'),'HKLM')+DOC.pol_declarations(pol(key=r'Software\Other'),'HKLM')
        self.assertEqual(DOC.match_catalog(self.model(),rows)['windows.synthetic.value'],[])

    def test_archive_identity_and_noncanonical_paths_are_rejected(self):
        raw,sha=archive({PREFIX+'Machine/registry.pol':pol()})
        with self.assertRaisesRegex(ValueError,'Pinned'): DOC.archive_declarations(raw,'0'*64)
        for name in ('../outside','/absolute','SYNTHETIC//alias','SYNTHETIC/../alias','C:\\absolute'):
            raw,sha=archive({name:b'SYNTHETIC',PREFIX+'Machine/registry.pol':pol()})
            with self.subTest(name=name), self.assertRaises(ValueError): DOC.archive_declarations(raw,sha)

    def test_unrecognized_archive_members_never_become_proofs(self):
        raw,sha=archive({PREFIX+'Machine/registry.pol':pol(),'SYNTHETIC/Run.ps1':b'throw "MUST_NOT_RUN"',
                         'SYNTHETIC/Other/Machine/registry.pol':pol(name='Unverified')})
        rows,members=DOC.archive_declarations(raw,sha)
        self.assertEqual(len(rows),1);self.assertEqual(len(members),1)


if __name__ == '__main__': unittest.main()
