"""Extract registry type declarations from pinned public documents, without applying policies."""
import argparse
import datetime
import hashlib
import importlib.util
import io
import json
from pathlib import Path, PurePosixPath
import re
import struct
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('winsec_documentary_bindings', Path(__file__).with_name('registry_documentation.py'))
BINDINGS = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(BINDINGS)
ARCHIVE_URL = 'https://download.microsoft.com/download/8/5/c/85c25433-a1b0-4ffa-9429-7e023e7da8d8/Windows%2011%20v24H2%20Security%20Baseline.zip'
ARCHIVE_SHA256 = 'b75439a231c64edaccaad16a16268d199f56ce78273104e117d893f82cf174a5'
LANDING = 'https://www.microsoft.com/en-us/download/details.aspx?id=55319'
FORMAT_REFERENCES = {
    'inf': 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpsb/3a14ca47-a22f-43c5-b35e-6be791003ca7',
    'pol': 'https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpreg/5c092c22-bf6b-4e7f-b180-b20743d368f5',
    'polOverview': 'https://learn.microsoft.com/en-us/previous-versions/windows/desktop/Policy/registry-policy-file-format',
}
KINDS = {1:'String', 2:'ExpandString', 3:'Binary', 4:'DWord', 5:'DWordBigEndian', 6:'Link',
         7:'MultiString', 8:'ResourceList', 9:'FullResourceDescriptor', 10:'ResourceRequirementsList', 11:'QWord'}
INF_KINDS = {key: KINDS[key] for key in (1, 2, 3, 4, 7)}
POL_KINDS = {key: KINDS[key] for key in (1, 2, 3, 4, 5, 7, 11)}
PROOF_SCOPE = 'PUBLISHED_CONFIGURATION_TYPE_AND_BINDING_ONLY_NOT_NATIVE_VALIDATION_OR_VALUE_DOMAIN'


def declaration(path, name, code, location):
    # Special policy operations never become a property/type declaration.
    if not name or name.startswith('**') or code == 0:
        return None
    if code not in KINDS:
        raise ValueError('Unknown registry type code')
    BINDINGS.registry_key(path)
    if not name.isascii() or not re.fullmatch('[A-Za-z_][A-Za-z0-9_]*', name):
        return None  # Documentary matching is limited to this catalog's identifier grammar.
    return {'path':path, 'nativeProperty':name, 'registryTypeCode':code, 'registryKind':KINDS[code],
            **location, 'proofScope':PROOF_SCOPE}


def unique(rows):
    seen = set()
    for row in rows:
        key = (BINDINGS.registry_key(row['path']), row['nativeProperty'].lower())
        if key in seen:
            raise ValueError('Ambiguous duplicate registry declaration in one member')
        seen.add(key)
    return rows


def inf_declarations(raw):
    if not raw.startswith(b'\xff\xfe') or len(raw) > 4 * 1024 * 1024:
        raise ValueError('Expected bounded UTF-16LE security template')
    section = ''; rows = []
    for number, line in enumerate(raw[2:].decode('utf-16-le', errors='strict').splitlines(), 1):
        line = line.strip()
        if not line or line.startswith(';'):
            continue
        if line.startswith('['):
            if not re.fullmatch(r'\[[^\[\]]+\]', line):
                raise ValueError('Malformed template section')
            section = line.lower()
        elif section == '[registry values]':
            match = re.fullmatch(r'("[^"]+"|[^=]+)\s*=\s*([0-9]+),.*', line)
            if not match:
                raise ValueError('Malformed registry template declaration')
            binding = match[1].strip().strip('"'); code = int(match[2])
            if code not in INF_KINDS:
                raise ValueError('Registry type is not admitted by the security-template protocol')
            # MACHINE is explicit; never infer a hive from a name or an unrelated section.
            if not binding.startswith('MACHINE\\'):
                continue
            key, separator, name = binding[len('MACHINE\\'):].rpartition('\\')
            if not separator or not key:
                raise ValueError('Incomplete registry binding')
            row = declaration('HKLM\\'+key, name, code, {'format':'SECURITY_TEMPLATE', 'line':number})
            if row:
                rows.append(row)
    return unique(rows)


def pol_declarations(raw, hive):
    if hive not in ('HKLM', 'HKCU') or len(raw) > 4 * 1024 * 1024 or raw[:8] != b'PReg\x01\0\0\0':
        raise ValueError('Expected bounded Registry.pol version 1 and explicit hive')
    position = 8; rows = []
    def take(size):
        nonlocal position
        if size < 0 or position + size > len(raw):
            raise ValueError('Truncated policy entry')
        value = raw[position:position+size]; position += size
        return value
    def delimiter(value):
        if take(2) != value.encode('utf-16-le'):
            raise ValueError('Malformed policy delimiter')
    def text():
        data = bytearray()
        while True:
            unit = take(2)
            if unit == b'\0\0':
                return data.decode('utf-16-le', errors='strict')
            data += unit
            if len(data) > 65536:
                raise ValueError('Policy identifier exceeds the input limit')
    while position < len(raw):
        offset = position; delimiter('['); key = text(); delimiter(';'); name = text(); delimiter(';')
        code = struct.unpack('<I', take(4))[0]; delimiter(';')
        size = struct.unpack('<I', take(4))[0]; delimiter(';')
        if size > 65535:
            raise ValueError('Policy data exceeds protocol size limit')
        data = take(size); delimiter(']')
        if not key or key.startswith(('\\','HKLM\\','HKCU\\','HKEY_')) or '\x00' in key:
            raise ValueError('Policy key must be relative to its documented hive')
        if not size or not code or not name or name.startswith('**'):
            continue  # Key-only and deletion/security operations are not value proofs.
        if len(name) > 259 or code not in POL_KINDS:
            raise ValueError('Unknown registry type code')
        if code in (4, 5, 11) and size != (8 if code == 11 else 4):
            raise ValueError('Integer declaration size does not match its type')
        if code in (1, 2, 7) and (size % 2 or not data.endswith(b'\0\0')):
            raise ValueError('Malformed policy string data')
        if code == 7 and not data.endswith(b'\0'*4):
            raise ValueError('Malformed policy multi-string data')
        # Payload bytes are checked/skipped, never returned, decoded as values or persisted.
        row = declaration(hive+'\\'+key, name, code, {'format':'REGISTRY_POL_V1', 'recordOffset':offset})
        if row:
            rows.append(row)
    return unique(rows)


def archive_declarations(raw, expected_sha256=ARCHIVE_SHA256):
    if len(raw) > 4 * 1024 * 1024 or hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError('Pinned archive SHA-256 or size mismatch; explicit source review required')
    rows = []; members = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        if len(entries) > 10000 or sum(entry.file_size for entry in entries) > 64 * 1024 * 1024:
            raise ValueError('Archive expanded size or member count exceeds input limits')
        names = set()
        for entry in entries:
            name = entry.filename.rstrip('/')
            if not name or '\\' in name or ':' in name or PurePosixPath(name).is_absolute() or '..' in PurePosixPath(name).parts or str(PurePosixPath(name)) != name:
                raise ValueError('Noncanonical documentary member path')
            if name.lower() in names or entry.flag_bits & 1:
                raise ValueError('Duplicate or encrypted documentary member')
            names.add(name.lower())
            match = re.search(r'/DomainSysvol/GPO/(Machine|User)/(registry\.pol|microsoft/windows nt/SecEdit/GptTmpl\.inf)\Z', name, re.IGNORECASE | re.ASCII)
            if not match:
                continue
            if entry.file_size > 4 * 1024 * 1024:
                raise ValueError('Documentary member exceeds input limit')
            data = archive.read(entry)
            if match[2].lower() == 'registry.pol':
                declared = pol_declarations(data, 'HKLM' if match[1].lower() == 'machine' else 'HKCU')
            else:
                if match[1].lower() != 'machine':
                    raise ValueError('Security template has unexpected scope')
                declared = inf_declarations(data)
            member_sha = hashlib.sha256(data).hexdigest()
            members[name] = {'sha256':member_sha, 'bytes':len(data), 'declarations':len(declared)}
            rows.extend(dict(row, member=name, memberSha256=member_sha) for row in declared)
    if not members:
        raise ValueError('No recognized documentary members')
    return rows, members


def match_catalog(model, rows):
    sources = {source['id']:source for source in model['sources']}
    result = {}
    for prop in model['properties']:
        source = sources[prop['sourceRef']]
        matches = BINDINGS.match_bindings(rows, source['path'], prop['nativeProperty'])
        if len({row['registryKind'] for row in matches}) > 1:
            raise ValueError('Conflicting published kinds; keep the property blocked for review')
        result[prop['id']] = matches
    return result


def build_report(reviewed_on):
    datetime.date.fromisoformat(reviewed_on)
    model_bytes = (ROOT/'tools/registry-pilot-definitions.json').read_bytes()
    raw = BINDINGS.fetch(ARCHIVE_URL)
    declarations, members = archive_declarations(raw)
    matches = match_catalog(json.loads(model_bytes), declarations)
    return {'kind':'WINSEC_REGISTRY_CONFIGURATION_DOCUMENTATION_1', 'reviewedOn':reviewed_on,
        'source':{'url':ARCHIVE_URL, 'landing':LANDING, 'version':'Windows 11 v24H2',
                  'sha256':hashlib.sha256(raw).hexdigest(), 'bytes':len(raw)},
        'formatReferences':FORMAT_REFERENCES, 'definitionsSha256':hashlib.sha256(model_bytes).hexdigest(),
        'members':members, 'matches':matches, 'matchedProperties':sum(bool(rows) for rows in matches.values()),
        'proofScope':PROOF_SCOPE, 'configurationValuesExported':False, 'policiesImported':False,
        'nativeQueriesPerformed':False, 'windowsValidated':0, 'activeContractsChanged':False, 'writerEnabled':False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fetch', action='store_true')
    parser.add_argument('--review-date', required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    if not args.fetch:
        parser.error('Only --fetch permits downloading the fixed documentary source; tests run offline')
    if args.report.exists():
        raise ValueError('Use a new report; historical documentary reports are immutable')
    result = build_report(args.review_date)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2); stream.write('\n')
    print(json.dumps({'matchedProperties':result['matchedProperties'], 'nativeQueries':False, 'policiesImported':False}))
