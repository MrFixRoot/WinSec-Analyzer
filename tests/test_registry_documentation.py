import importlib.util
import io
import unittest
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('registry_documentation', ROOT / 'tools/registry_documentation.py')
DOCS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DOCS)


def protocol(name='SyntheticValue', kind='REG_DWORD', key=r'SOFTWARE\Synthetic', values=(0, 1)):
    rows = ''.join(f'<tr><td>0x{n:08x}</td><td>Synthetic meaning</td></tr>' for n in values)
    return f'<main><p>Key: {key}</p><p>Value: "{name}"</p><p>Type: {kind}</p><table>{rows}</table></main>'


def workbook(admin=(), security=(), formula=False, header='Registry Information'):
    def sheet(registry_col, context_col, title, rows):
        cells = [(1, registry_col, title), (1, context_col, 'Scope')]
        cells.extend((i, c, v) for i, (context, value) in enumerate(rows, 2) for c, v in [(context_col, context), (registry_col, value)])
        grouped = {}
        for row, col, value in cells:
            content = ('<f>"SYNTHETIC"</f><v>0</v>' if formula and row == 2 and col == registry_col else
                       '<is><t>' + escape(value) + '</t></is>')
            grouped.setdefault(row, []).append(f'<c r="{col}{row}" t="inlineStr">{content}</c>')
        return ('<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>' +
                ''.join(f'<row r="{row}">'+''.join(parts)+'</row>' for row, parts in grouped.items()) + '</sheetData></worksheet>')
    data = io.BytesIO()
    with zipfile.ZipFile(data, 'w') as archive:
        archive.writestr('xl/sharedStrings.xml', '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"/>')
        archive.writestr('xl/worksheets/sheet2.xml', sheet('F', 'D', header, admin))
        archive.writestr('xl/worksheets/sheet3.xml', sheet('E', 'B', 'Registry Settings', security))
    return data.getvalue()


class RegistryDocumentExtractionTests(unittest.TestCase):
    def test_protocol_requires_exact_explicit_key_name_kind(self):
        result = DOCS.parse_protocol(protocol(values=(0, 1, 3)), r'SOFTWARE\Synthetic', 'SyntheticValue')
        self.assertEqual(result['registryKind'], 'DWord')
        self.assertEqual(result['registryValues'], ['0', '1', '3'])
        self.assertIn('NOT_NATIVE', result['proofScope'])
        for document in [protocol(name='SyntheticValueSuffix'), protocol(key=r'SOFTWARE\Other'), protocol(kind='int'),
                         protocol().replace('</main>', '<p>Type: REG_SZ</p></main>')]:
            with self.subTest(document=document), self.assertRaises(ValueError):
                DOCS.parse_protocol(document, r'SOFTWARE\Synthetic', 'SyntheticValue')

    def test_navigation_scripts_and_style_do_not_become_proof(self):
        outside = '<nav><p>Type: REG_SZ</p></nav>'
        script = '<script>Type: REG_SZ</script><style>Value: Other</style>'
        result = DOCS.parse_protocol(outside + protocol().replace('<main>', '<main>'+script), r'SOFTWARE\Synthetic', 'SyntheticValue')
        self.assertEqual(result['registryKind'], 'DWord')
        with self.assertRaises(ValueError):
            DOCS.parse_protocol(outside+'<main><p>CSP Format: int</p></main>', r'SOFTWARE\Synthetic', 'SyntheticValue')

    def test_modern_and_protocol_value_domains_remain_distinct(self):
        html = '<main><table><tr><td>Label</td><td>SyntheticValue</td><td>0 = A<br>1 = B<br>3 (Default) = C</td></tr></table></main>'
        modern = DOCS.parse_modern_domains(html)['SyntheticValue']
        old = DOCS.parse_protocol(protocol(), r'SOFTWARE\Synthetic', 'SyntheticValue')['registryValues']
        self.assertEqual(modern, ['0', '1', '3'])
        self.assertEqual(old, ['0', '1'])
        with self.assertRaises(ValueError):
            DOCS.parse_modern_domains(html.replace('</table>', '<tr><td>Other</td><td>SyntheticValue</td><td>0 = A</td></tr></table>'))

    def test_local_account_registry_kind_needs_a_complete_table(self):
        html = '<main><table>' + ''.join('<tr><td></td><td>'+name+'</td><td>'+value+'</td></tr>' for name, value in [
            ('Registry subkey', r'HKEY_LOCAL_MACHINE\SOFTWARE\Synthetic'),
            ('Registry value name', 'SyntheticValue'), ('Registry value type', 'DWORD')]) + '</table></main>'
        result = DOCS.parse_local_account_type(html)
        self.assertEqual(result['registryKind'], 'DWord')
        with self.assertRaises(ValueError):
            DOCS.parse_local_account_type(html.replace('Registry value type', 'CSP Format'))

    def test_inline_kind_requires_the_complete_bound_path(self):
        html = '<main><p>Setting the HKEY_LOCAL_MACHINE\\Software\\Synthetic\\SyntheticValue registry value to DWORD=1.</p></main>'
        proof = DOCS.parse_inline_registry_type(html, r'HKLM:\Software\Synthetic', 'SyntheticValue')
        self.assertEqual(proof['registryKind'], 'DWord')
        self.assertNotIn('value', proof)
        for document in (html.replace('SyntheticValue', 'SyntheticValueSuffix'),
                         html.replace('Software\\Synthetic', 'Software\\Other'),
                         html.replace('DWORD=1', 'int=1'), html+html):
            with self.subTest(document=document), self.assertRaises(ValueError):
                DOCS.parse_inline_registry_type(document, r'HKLM:\Software\Synthetic', 'SyntheticValue')

    def test_inline_declaration_cannot_be_inferred_from_unrelated_type_text(self):
        html = '<main><p>HKEY_LOCAL_MACHINE\\Software\\Synthetic\\SyntheticValue</p><p>OtherValue registry value to DWORD=1.</p></main>'
        with self.assertRaises(ValueError):
            DOCS.parse_inline_registry_type(html, r'HKLM:\Software\Synthetic', 'SyntheticValue')
        with self.assertRaises(ValueError):
            DOCS.parse_inline_registry_type(html.replace('OtherValue ', ''), r'HKLM:\Software\Synthetic', 'SyntheticValue')
        with self.assertRaises(ValueError):
            DOCS.parse_inline_registry_type('<script>HKEY_LOCAL_MACHINE\\Software\\Synthetic\\SyntheticValue registry value to DWORD=1.</script>',
                                            r'HKLM:\Software\Synthetic', 'SyntheticValue')
        with self.assertRaises(ValueError):
            DOCS.parse_inline_registry_type('<main><nav><p>HKEY_LOCAL_MACHINE\\Software\\Synthetic\\SyntheticValue registry value to DWORD=1.</p></nav></main>',
                                            r'HKLM:\Software\Synthetic', 'SyntheticValue')

    def test_workbook_binding_does_not_imply_a_registry_type(self):
        result = DOCS.workbook_bindings(workbook(admin=[('Machine', r'HKLM\Software\Synthetic!SyntheticValue')]))
        self.assertEqual(result[0]['cell'], 'F2')
        self.assertIsNone(result[0]['registryKind'])
        self.assertEqual(len(DOCS.match_bindings(result, r'HKLM:\Software\Synthetic', 'SyntheticValue')), 1)

    def test_exact_matching_rejects_prefixes_other_hives_and_other_keys(self):
        result = DOCS.workbook_bindings(workbook(admin=[
            ('Machine', r'HKLM\Software\Synthetic!EnableVirtualizationBasedSecurity'),
            ('User', r'HKCU\Software\Synthetic!EnableVirtualization'),
            ('Machine', r'HKLM\Software\Other!EnableVirtualization')]))
        self.assertEqual(DOCS.match_bindings(result, r'HKLM:\Software\Synthetic', 'EnableVirtualization'), [])
        values = DOCS.parse_bindings(r'HKLM\Software\With Spaces!RestrictAnonymousSAM HKLM\Software\With Spaces!RestrictAnonymous')
        self.assertEqual([v['nativeProperty'] for v in values], ['RestrictAnonymousSAM', 'RestrictAnonymous'])
        self.assertEqual(len(DOCS.match_bindings(values, r'HKLM:\Software\With Spaces', 'RestrictAnonymous')), 1)
        self.assertNotEqual(DOCS.registry_key(r'HKLM:\Software\XHKLM:Y'), DOCS.registry_key(r'HKLM:\Software\XHKLMY'))
        self.assertEqual(DOCS.registry_key(r'HKEY_LOCAL_MACHINE\Software\Synthetic'), DOCS.registry_key(r'HKLM:\Software\Synthetic'))

    def test_security_sheet_scope_is_explicit_and_unscoped_keys_remain_unknown(self):
        result = DOCS.workbook_bindings(workbook(security=[
            (r'Computer Configuration\Synthetic', r'SOFTWARE\Synthetic\SyntheticValue'),
            ('Unknown context', r'SOFTWARE\Synthetic\UnknownValue'),
            ('Unknown context', r'MACHINE\System\Synthetic\ExplicitValue')]))
        self.assertEqual([r['nativeProperty'] for r in result], ['SyntheticValue', 'ExplicitValue'])
        self.assertEqual(result[0]['hiveBasis'], 'COMPUTER_OR_USER_CONFIGURATION_COLUMN')

    def test_layout_formulas_and_scope_conflicts_fail_closed(self):
        for raw in [workbook(header='CSP Format'), workbook(admin=[('Machine', r'HKLM\Software\Synthetic!X')], formula=True),
                    workbook(admin=[('Machine', r'HKCU\Software\Synthetic!X')])]:
            with self.assertRaises(ValueError):
                DOCS.workbook_bindings(raw)
        with self.assertRaises(ValueError):
            DOCS.xml(b'<!DOCTYPE x [<!ENTITY t "x">]><x>&t;</x>')

    def test_fetch_rejects_non_primary_urls_before_network(self):
        for url in ['http://learn.microsoft.com/x', 'https://example.com/x', 'file:///C:/Windows/x']:
            with self.assertRaises(ValueError):
                DOCS.fetch(url)


if __name__ == '__main__':
    unittest.main()
