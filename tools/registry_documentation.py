"""Read published Microsoft documents as data. No Windows APIs, installs or collectors."""
import argparse
import concurrent.futures
import datetime
import hashlib
import io
import json
import re
import urllib.request
import zipfile
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
PROTOCOL_BASE = 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpsb/'
PROTOCOLS = {
    'FilterAdministratorToken': '7c705718-f58e-4886-8057-37c8fd9aede1',
    'ConsentPromptBehaviorAdmin': '341747f5-6b5d-4d30-85fc-fa1cc04038d4',
    'ConsentPromptBehaviorUser': '15f4f7b3-d966-4ff4-8393-cb22ea1c3a63',
    'EnableInstallerDetection': 'c2b4efc5-2fe8-4dc9-95f7-2417b3d4cc6d',
    'ValidateAdminCodeSignatures': 'a9b816e0-075b-4674-a1a9-cecd1d9523e7',
    'EnableLUA': '958053ae-5397-4f96-977f-b7700ee461ec',
    'PromptOnSecureDesktop': '9ad50fd3-4d8d-4870-9f5b-978ce292b9d8',
    'EnableVirtualization': '932a34b5-48e7-44c0-b6d2-a57aadef1799',
}
MODERN_UAC = 'https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration'
LOCAL_ACCOUNTS = 'https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts'
ANONYMOUS_API = 'https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-impersonateanonymoustoken'
WORKBOOK = 'https://download.microsoft.com/download/f600ceeb-5021-4ded-bbbc-2efa6327fecc/Windows11-24H2-V2.xlsx'
WORKBOOK_LANDING = 'https://www.microsoft.com/en-us/download/details.aspx?id=108294'
NS = {'s': 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'}
KINDS = {'REG_DWORD': 'DWord', 'DWORD': 'DWord', 'REG_SZ': 'String',
         'REG_EXPAND_SZ': 'ExpandString', 'REG_MULTI_SZ': 'MultiString', 'REG_QWORD': 'QWord'}


class Article(HTMLParser):
    """Only main/article text and table cells; ignore scripts, styles and navigation."""
    def __init__(self, html):
        super().__init__(convert_charrefs=True)
        self.active = False
        self.skip = 0
        self.text = []
        self.tables = []
        self.paragraphs = []
        self.paragraph = None
        self.table = self.row = self.cell = None
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        if tag == 'main':
            self.active = True
        if not self.active:
            return
        if tag in ('script', 'style', 'nav'):
            self.skip += 1
        if self.skip:
            return
        if tag == 'p':
            if self.paragraph is not None:
                raise ValueError('Nested documentation paragraphs are not supported')
            self.paragraph = []
        if tag == 'table':
            if self.table is not None:
                raise ValueError('Nested documentation tables are not supported')
            self.table = []
        elif tag == 'tr':
            self.row = []
        elif tag in ('td', 'th'):
            self.cell = []
        elif tag == 'br':
            self.handle_data('\n')

    def handle_endtag(self, tag):
        if tag in ('script', 'style', 'nav') and self.skip:
            self.skip -= 1
            return
        if not self.active or self.skip:
            return
        if tag == 'p' and self.paragraph is not None:
            self.paragraphs.append(''.join(self.paragraph))
            self.paragraph = None
        if tag in ('td', 'th') and self.cell is not None:
            if self.row is not None:
                self.row.append(''.join(self.cell).replace('\xa0', ' ').strip())
            self.cell = None
        elif tag == 'tr' and self.row is not None:
            if self.table is not None:
                self.table.append(self.row)
            self.row = None
        elif tag == 'table' and self.table is not None:
            self.tables.append(self.table)
            self.table = None
        if tag in ('p', 'div', 'tr', 'h1', 'h2', 'h3', 'li'):
            self.text.append('\n')
            if self.cell is not None:
                self.cell.append('\n')
        if tag == 'main':
            self.active = False

    def handle_data(self, value):
        if self.active and not self.skip:
            self.text.append(value)
            if self.cell is not None:
                self.cell.append(value)
            if self.paragraph is not None:
                self.paragraph.append(value)


def registry_key(value):
    value = value.strip()
    if not value.isascii() or '\x00' in value:
        raise ValueError('Unexpected registry binding token')
    prefix = re.match(r'\A(HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKLM|HKCU):?\\', value, re.IGNORECASE | re.ASCII)
    if prefix:
        hive = 'HKLM' if prefix[1].upper() in ('HKLM', 'HKEY_LOCAL_MACHINE') else 'HKCU'
        value = hive + '\\' + value[prefix.end():]
    return value.lower()


def parse_protocol(html, expected_key, expected_name):
    article = Article(html)
    text = ''.join(article.text).replace('\xa0', ' ')
    facts = {}
    for label in ('Key', 'Value', 'Type'):
        matches = re.findall(r'^\s*' + label + r':\s*([^\n]+)', text, re.MULTILINE)
        if len(matches) != 1:
            raise ValueError('Protocol requires one exact ' + label + ' declaration')
        facts[label] = matches[0].strip().strip('"')
    if registry_key(facts['Key']) != registry_key(expected_key) or facts['Value'] != expected_name:
        raise ValueError('Protocol key/value does not match requested property')
    if facts['Type'] not in KINDS:
        raise ValueError('Protocol does not explicitly declare a supported registry kind')
    numbers = set()
    for table in article.tables:
        for row in table:
            if row and re.fullmatch(r'0x[0-9A-Fa-f]{8}', row[0]):
                numbers.add(int(row[0], 16))
    return {'keyWithoutHive': facts['Key'], 'nativeProperty': expected_name,
            'registryKind': KINDS[facts['Type']], 'registryValues': [str(n) for n in sorted(numbers)],
            'proofScope': 'PUBLISHED_PROTOCOL_DECLARATION_NOT_NATIVE_WINDOWS11_VALIDATION'}


def parse_modern_domains(html):
    article = Article(html)
    domains = {}
    for table in article.tables:
        for row in table:
            if len(row) == 3 and re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*', row[1]):
                values = re.findall(r'(?:^|\n)\s*([0-9]+)(?:\s*\([^)]*\))?\s*=', row[2])
                if values:
                    if row[1] in domains:
                        raise ValueError('Ambiguous modern registry domain')
                    domains[row[1]] = sorted(set(values), key=int)
    if not domains:
        raise ValueError('No modern registry domains found')
    return domains


def parse_local_account_type(html):
    matches = []
    for table in Article(html).tables:
        labels = {}
        for row in table:
            if len(row) == 3:
                label = row[1].strip().lower()
                if label in ('registry subkey', 'registry value name', 'registry value type'):
                    if label in labels:
                        raise ValueError('Ambiguous local account registry declaration')
                    labels[label] = row[2].strip().strip('`')
        if len(labels) == 3:
            kind = KINDS.get(labels['registry value type'])
            if kind:
                matches.append({'path': labels['registry subkey'], 'nativeProperty': labels['registry value name'], 'registryKind': kind})
    if len(matches) != 1:
        raise ValueError('Expected one complete local account registry table')
    return matches[0]


def parse_inline_registry_type(html, expected_key, expected_name):
    """A type must bind to the complete value path in one explicit declaration."""
    pattern = (r'\b(HKEY_LOCAL_MACHINE\\[A-Za-z0-9_ .\\-]+?)\s+registry value to\s+'
               r'(DWORD|REG_DWORD)=[0-9]+\b')
    matches = []
    for paragraph in Article(html).paragraphs:
        text = ' '.join(paragraph.split())
        for match in re.finditer(pattern, text, re.ASCII):
            key, separator, name = match[1].rpartition('\\')
            if separator and registry_key(key) == registry_key(expected_key) and name.lower() == expected_name.lower():
                matches.append({'path':key, 'nativeProperty':name, 'registryKind':KINDS[match[2]],
                                'proofScope':'EXPLICIT_WIN32_TYPE_BINDING_NOT_VALUE_DOMAIN_OR_NATIVE_VALIDATION'})
    if len(matches) != 1:
        raise ValueError('Expected one exact inline registry type declaration')
    return matches[0]


def parse_bindings(text, context_hive=None):
    """Exact value tokens, never substring/name-only matches across registry paths."""
    text = text.strip()
    bindings = []
    if '!' in text:
        pattern = r'(?:^|\s)(HKLM|HKCU)\\(.+?)!([A-Za-z_][A-Za-z0-9_]*)(?=\s+(?:HKLM|HKCU)\\|$)'
        for match in re.finditer(pattern, text):
            bindings.append({'path': match[1] + '\\' + match[2], 'nativeProperty': match[3], 'hiveBasis': 'EXPLICIT_CELL_HIVE'})
    elif '\\' in text:
        path, name = text.rsplit('\\', 1)
        if path.startswith('MACHINE\\'):
            path = 'HKLM\\' + path[len('MACHINE\\'):]
            basis = 'EXPLICIT_MACHINE_CELL'
        elif path.startswith(('HKLM\\', 'HKCU\\')):
            basis = 'EXPLICIT_CELL_HIVE'
        elif context_hive and path.startswith(('SOFTWARE\\', 'Software\\', 'System\\', 'SYSTEM\\')):
            path = context_hive + '\\' + path
            basis = 'COMPUTER_OR_USER_CONFIGURATION_COLUMN'
        else:
            return []
        if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', name):
            bindings.append({'path': path, 'nativeProperty': name, 'hiveBasis': basis})
    return bindings


def xml(raw):
    if b'<!DOCTYPE' in raw.upper() or b'<!ENTITY' in raw.upper():
        raise ValueError('Document XML must not contain DTD/entities')
    return ET.fromstring(raw)


def workbook_bindings(raw):
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError('Workbook exceeds the documentary input limit')
    results = []
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        if sum(item.file_size for item in archive.infolist()) > 64 * 1024 * 1024:
            raise ValueError('Workbook expanded size exceeds the input limit')
        if len(archive.namelist()) != len(set(archive.namelist())):
            raise ValueError('Duplicate workbook entries')
        strings = [''.join(t.text or '' for t in si.findall('.//s:t', NS))
                   for si in xml(archive.read('xl/sharedStrings.xml'))]
        for part, registry_col, context_col, header in [
            ('xl/worksheets/sheet2.xml', 'F', 'D', 'Registry Information'),
            ('xl/worksheets/sheet3.xml', 'E', 'B', 'Registry Settings'),
        ]:
            rows = []
            for row in xml(archive.read(part)).findall('.//s:row', NS):
                cells = {}
                for cell in row.findall('s:c', NS):
                    coordinate = cell.get('r', '')
                    col = re.sub(r'[0-9]+$', '', coordinate)
                    if col not in (registry_col, context_col):
                        continue
                    if cell.find('s:f', NS) is not None:
                        raise ValueError('Formula is not a documentary binding')
                    value = cell.find('s:v', NS)
                    text = '' if value is None else value.text or ''
                    if cell.get('t') == 's' and text:
                        text = strings[int(text)]
                    elif cell.get('t') == 'inlineStr':
                        text = ''.join(t.text or '' for t in cell.findall('.//s:t', NS))
                    cells[col] = (coordinate, text)
                rows.append(cells)
            if not rows or rows[0].get(registry_col, ('', ''))[1] != header:
                raise ValueError('Unexpected workbook layout')
            for cells in rows[1:]:
                coordinate, value = cells.get(registry_col, ('', ''))
                context = cells.get(context_col, ('', ''))[1]
                hive = 'HKLM' if context == 'Machine' or context.startswith('Computer Configuration\\') else 'HKCU' if context == 'User' or context.startswith('User Configuration\\') else None
                for binding in parse_bindings(value, hive):
                    explicit_hive = registry_key(binding['path']).split('\\', 1)[0]
                    if hive and explicit_hive != hive.lower():
                        raise ValueError('Contradictory workbook scope and registry hive')
                    results.append(dict(binding, worksheetPart=part, cell=coordinate, registryKind=None,
                                        proofScope='BINDING_ONLY_NO_REGISTRY_TYPE_IN_WORKBOOK'))
    return results


def match_bindings(bindings, path, name):
    key = registry_key(path)
    return [binding for binding in bindings if registry_key(binding['path']) == key and binding['nativeProperty'].lower() == name.lower()]


def fetch(url):
    if urlsplit(url).scheme != 'https' or urlsplit(url).hostname not in {'learn.microsoft.com', 'download.microsoft.com'}:
        raise ValueError('Only the configured primary document hosts may be fetched')
    with urllib.request.urlopen(url, timeout=30) as response:
        if urlsplit(response.geturl()).hostname not in {'learn.microsoft.com', 'download.microsoft.com'}:
            raise ValueError('Document redirected outside primary hosts')
        raw = response.read(4 * 1024 * 1024 + 1)
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError('Document exceeds the input limit')
    return raw


def build_report(reviewed_on):
    datetime.date.fromisoformat(reviewed_on)
    model_bytes = (ROOT / 'tools/registry-pilot-definitions.json').read_bytes()
    model = json.loads(model_bytes)
    requests = {name: PROTOCOL_BASE + slug for name, slug in PROTOCOLS.items()}
    requests.update(modernUac=MODERN_UAC, localAccounts=LOCAL_ACCOUNTS, workbook=WORKBOOK, anonymousApi=ANONYMOUS_API)
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        documents = dict(zip(requests, pool.map(fetch, requests.values())))
    facts = {}
    for name in PROTOCOLS:
        facts[name] = parse_protocol(documents[name].decode('utf8'), r'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', name)
    modern = parse_modern_domains(documents['modernUac'].decode('utf8'))
    account = parse_local_account_type(documents['localAccounts'].decode('utf8'))
    source = next(s for s in model['sources'] if s['id'] == 'uac.policies')
    if registry_key(account['path']) != registry_key(source['path']) or account['nativeProperty'] != 'LocalAccountTokenFilterPolicy':
        raise ValueError('Local account binding differs from the catalog')
    bindings = workbook_bindings(documents['workbook'])
    anonymous = parse_inline_registry_type(documents['anonymousApi'].decode('utf8'),
        r'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'EveryoneIncludesAnonymous')
    property_bindings = {}
    for source in model['sources']:
        for prop in (p for p in model['properties'] if p['sourceRef'] == source['id']):
            property_bindings[prop['id']] = match_bindings(bindings, source['path'], prop['nativeProperty'])
    return {'kind': 'WINSEC_REGISTRY_DOCUMENTARY_EVIDENCE_1', 'reviewedOn': reviewed_on,
        'definitionsSha256': hashlib.sha256(model_bytes).hexdigest(),
        'sources': {name: {'url': url, 'sha256': hashlib.sha256(documents[name]).hexdigest(), 'bytes': len(documents[name])} for name, url in requests.items()},
        'protocolDeclarations': facts, 'modernUacDomains': modern, 'localAccountDeclaration': account,
        'inlineTypeDeclarations': {'EveryoneIncludesAnonymous':anonymous},
        'domainDifferences': [{'nativeProperty': name, 'protocol': facts[name]['registryValues'], 'modernTable': modern[name], 'resolution': 'KEEP_VERSIONED_DOMAINS_NO_VALUE_REJECTION'}
                              for name in facts if name in modern and facts[name]['registryValues'] != modern[name]],
        'workbook': {'landing': WORKBOOK_LANDING, 'version': 'Windows11-24H2-V2', 'publishedOn': '2025-07-24',
                     'matchingProperties': sum(bool(rows) for rows in property_bindings.values()), 'matches': property_bindings},
        'nativeQueriesPerformed': False, 'windowsValidated': 0, 'activeContractsChanged': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fetch', action='store_true', help='Explicitly GET the fixed Microsoft references; never Windows sources')
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--review-date', required=True, help='Explicit client review date, YYYY-MM-DD; not a native observation timestamp')
    args = parser.parse_args()
    if not args.fetch:
        parser.error('Network reads require --fetch; unit tests use synthetic documents offline')
    if args.report.exists():
        raise ValueError('Use a new documentary report; do not overwrite historical reports')
    result = build_report(args.review_date)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open('x', encoding='utf8') as stream:
        json.dump(result, stream, ensure_ascii=True, indent=2)
        stream.write('\n')
    print(json.dumps({'kind': result['kind'], 'protocolKinds': len(result['protocolDeclarations']),
                      'workbookBindingMatches': result['workbook']['matchingProperties'], 'nativeQueries': False}))
