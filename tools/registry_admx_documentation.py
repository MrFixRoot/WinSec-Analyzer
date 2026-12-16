"""Inspect pinned public ADMX bytes as documentation; never install or apply a policy."""
import argparse
import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import urllib.request
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('admx_bindings', Path(__file__).with_name('registry_documentation.py'))
BINDINGS = importlib.util.module_from_spec(SPEC); SPEC.loader.exec_module(BINDINGS)
URL = 'https://download.microsoft.com/download/bdb3aa7b-4d8b-4e76-bb96-c99572d99c69/Administrative%20Templates%20(.admx)%20for%20Windows%2011%20May%202025%20Update-V2.msi'
LANDING = 'https://www.microsoft.com/en-us/download/details.aspx?id=108293'
SHA256 = '8c4ff1b631d056775c7d36b8ec04e96299a71a0e45af4d61d3b49c9cd94557dc'
SIZE = 14819328
MEMBERS = {
    'staging_RemovableStorage.admx':'f773d680781538b4caa7fe08bd03678295687d83df3612f3520a30486b2dcb6a',
    'staging_RemoteAssistance.admx':'d0db8b6be20761c773136197a644eaab720abcbdfecc8df09ae1656fb0732174',
    'staging_WindowsExplorer.admx':'fbefc74ad9346fc30259812dbdbea66c21ab02816c2978d0d4d1a018696b2655',
}
NAMESPACE = 'http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions'
NS = {'p':NAMESPACE}
PROOF = 'ADMX_BINDING_AND_LITERAL_ONLY_NOT_REGISTRY_KIND_OR_EXHAUSTIVE_DOMAIN_OR_NATIVE_VALIDATION'
REFERENCES = {
    'literal':'https://learn.microsoft.com/en-us/previous-versions/windows/desktop/policy/element-1-decimal',
    'element':'https://learn.microsoft.com/en-us/previous-versions/windows/desktop/policy/element-decimal',
}


def literal(container):
    """Parse only explicit policy Value literals, never DecimalElement/storeAsText."""
    if container.attrib or len(container) != 1 or (container.text or '').strip():
        raise ValueError('Expected exactly one explicit ADMX Value literal')
    node = container[0]
    if len(node) or (node.tail or '').strip():
        raise ValueError('Nested ADMX literal is not supported')
    if node.tag == '{'+NAMESPACE+'}decimal':
        if set(node.attrib) != {'value'} or (node.text or '').strip():
            raise ValueError('Not an ADMX unsignedInt Value literal')
        text = node.attrib['value']
        if not re.fullmatch(r'[0-9]{1,10}', text, re.ASCII) or int(text) > 4294967295:
            raise ValueError('ADMX unsignedInt Value outside its declared width')
        return {'literalType':'ADMX_UNSIGNED_INT', 'value':str(int(text))}
    if node.tag == '{'+NAMESPACE+'}string' and not node.attrib:
        return {'literalType':'ADMX_STRING', 'value':node.text or ''}
    if node.tag == '{'+NAMESPACE+'}delete' and not node.attrib and not (node.text or '').strip():
        return {'literalType':'ADMX_DELETE', 'value':None}
    raise ValueError('Unsupported ADMX Value literal; do not guess its registry kind')


def declarations(raw):
    if not isinstance(raw, bytes) or len(raw) > 1024 * 1024:
        raise ValueError('ADMX exceeds the documentary input limit')
    encoding = 'utf-16' if raw.startswith((b'\xff\xfe', b'\xfe\xff')) else 'utf-8-sig'
    text = raw.decode(encoding, errors='strict')
    if '\x00' in text or '<!DOCTYPE' in text.upper() or '<!ENTITY' in text.upper():
        raise ValueError('ADMX DTD/entities are forbidden')
    root = ET.fromstring(text)
    if root.tag != '{'+NAMESPACE+'}policyDefinitions' or root.attrib.get('schemaVersion') != '1.0':
        raise ValueError('Unsupported ADMX namespace/schema')
    pending = [(root, 0)]; count = 0
    while pending:
        node, depth = pending.pop(); count += 1
        if depth > 32 or count > 20000:
            raise ValueError('ADMX structural input limit exceeded')
        pending.extend((child, depth+1) for child in node)
    containers = root.findall('p:policies', NS)
    if len(containers) != 1:
        raise ValueError('Expected one policies container')
    result = []; ids = set()
    for policy in containers[0]:
        if policy.tag != '{'+NAMESPACE+'}policy':
            raise ValueError('Unexpected ADMX policy declaration')
        name = policy.attrib.get('name', '')
        scope = policy.attrib.get('class')
        if not name or name in ids or scope not in ('Machine', 'User', 'Both'):
            raise ValueError('Duplicate policy ID or invalid explicit scope')
        ids.add(name)
        key = policy.attrib.get('key', '')
        value_name = policy.attrib.get('valueName')
        if not value_name:
            continue  # Element-specific values are outside this deliberately narrow parser.
        if not value_name.isascii() or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', value_name):
            continue  # Only this catalog's native identifier grammar may participate in matching.
        if not key or key.startswith('\\') or ':' in key or key.upper().startswith(('HKLM\\','HKCU\\','HKEY_')):
            raise ValueError('ADMX key must be relative to its explicit policy class')
        states = {}
        for state in ('enabledValue', 'disabledValue'):
            nodes = policy.findall('p:'+state, NS)
            if len(nodes) > 1:
                raise ValueError('Ambiguous policy state')
            if nodes:
                states[state] = literal(nodes[0])
        supported = policy.findall('p:supportedOn', NS)
        if len(supported) > 1:
            raise ValueError('Ambiguous supportedOn reference')
        for hive in (('HKLM','HKCU') if scope == 'Both' else ('HKLM',) if scope == 'Machine' else ('HKCU',)):
            path = hive+'\\'+key
            BINDINGS.registry_key(path)
            result.append({'path':path, 'nativeProperty':value_name, 'policyId':name,
                'policyClass':scope, 'supportedOnRef':supported[0].attrib.get('ref') if supported else None,
                'declaredPolicyStates':states, 'registryKind':None, 'proofScope':PROOF})
    return result


def match_catalog(model, rows):
    sources = {source['id']:source for source in model['sources']}
    matches = {}
    for prop in model['properties']:
        found = BINDINGS.match_bindings(rows, sources[prop['sourceRef']]['path'], prop['nativeProperty'])
        signatures = {json.dumps(row['declaredPolicyStates'], sort_keys=True) for row in found}
        if len(signatures) > 1:
            raise ValueError('Conflicting ADMX declarations require explicit review')
        matches[prop['id']] = found
    return matches


def fetch():
    # Fixed source, bounded GET, verified bytes before any archive process is invoked.
    with urllib.request.urlopen(URL, timeout=30) as response:
        final = urlsplit(response.geturl())
        if final.scheme != 'https' or final.hostname != 'download.microsoft.com':
            raise ValueError('Document redirected outside its primary host')
        raw = response.read(SIZE+1)
    verify_archive(raw)
    return raw


def verify_archive(raw):
    if len(raw) != SIZE or hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError('Pinned MSI size/hash mismatch; explicit review required')


def archive_members(raw, seven_zip):
    verify_archive(raw)
    executable = Path(seven_zip).resolve(strict=True)
    if not executable.is_file():
        raise ValueError('Expected an installed archive reader executable')
    result = {}
    with tempfile.TemporaryDirectory(prefix='winsec-documentary-admx-') as directory:
        source = Path(directory)/'document.msi'; source.write_bytes(raw)
        for name, digest in MEMBERS.items():
            # e -so streams only a fixed member. Never execute MSI, install templates, or
            # extract a path supplied by the archive. No shell, msiexec or policy APIs.
            proc = subprocess.run([str(executable), 'e', '-so', str(source), name],
                cwd=directory, capture_output=True, timeout=30, check=True)
            member = proc.stdout
            if len(member) > 1024*1024 or hashlib.sha256(member).hexdigest() != digest:
                raise ValueError('Pinned ADMX member size/hash mismatch')
            result[name] = member
    return result


def build_report(reviewed_on, seven_zip):
    datetime.date.fromisoformat(reviewed_on)
    model_bytes = (ROOT/'tools/registry-pilot-definitions.json').read_bytes()
    rows = []; members = archive_members(fetch(), seven_zip)
    for name, raw in members.items():
        rows.extend(dict(row, member=name, memberSha256=MEMBERS[name]) for row in declarations(raw))
    matches = match_catalog(json.loads(model_bytes), rows)
    return {'kind':'WINSEC_REGISTRY_ADMX_DOCUMENTATION_1', 'reviewedOn':reviewed_on,
        'source':{'url':URL, 'landing':LANDING, 'version':'Windows11-24H2-V2', 'sha256':SHA256, 'bytes':SIZE},
        'formatReferences':REFERENCES, 'definitionsSha256':hashlib.sha256(model_bytes).hexdigest(),
        'members':{name:{'sha256':MEMBERS[name], 'bytes':len(raw)} for name, raw in members.items()},
        'matches':matches, 'matchedProperties':sum(bool(rows) for rows in matches.values()),
        'proofScope':PROOF, 'registryKindsPromoted':0, 'policyLiteralsAreExhaustiveDomains':False,
        'templatesInstalled':False, 'policiesApplied':False, 'nativeQueriesPerformed':False,
        'windowsValidated':0, 'activeContractsChanged':False, 'writerEnabled':False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fetch', action='store_true')
    parser.add_argument('--seven-zip', type=Path, default=Path(os.environ.get('ProgramFiles', ''))/'7-Zip/7z.exe')
    parser.add_argument('--review-date', required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    if not args.fetch:
        parser.error('--fetch explicitly permits only downloading the pinned public document')
    if args.report.exists():
        raise ValueError('Use a new documentary report; do not overwrite history')
    result = build_report(args.review_date, args.seven_zip)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open('x', encoding='utf-8') as stream:
        json.dump(result, stream, indent=2); stream.write('\n')
    print(json.dumps({'matchedProperties':result['matchedProperties'], 'registryKindsPromoted':0, 'nativeQueries':False}))
