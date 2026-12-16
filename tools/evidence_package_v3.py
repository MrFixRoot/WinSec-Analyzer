"""Build/check a NEW readers-only Firewall 3 contract package; never snapshots."""
import argparse
import copy
import importlib.util
import json
import os
from pathlib import Path

SPEC = importlib.util.spec_from_file_location('evidence_v2', Path(__file__).with_name('evidence_package.py'))
V2 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V2)
MODEL = 'NATIVE_VALUE_ONCE_SHARED_REPRESENTATIONS_V1'
CONTRACT = '3.0.0-readers.1'
VERSION = '1.0.0-readers.2'


def representation_schema():
    return V2.obj(dict(encoding={'enum': ['LITERAL', 'INTEGER', 'ENUM']},
        nativeType={'type': ['string', 'null']}, shape={'enum': ['NULL', 'SCALAR', 'ARRAY']},
        underlyingType={'enum': ['UInt16', 'UInt32']}, flags={'type': 'boolean'},
        members={'type': 'object', 'propertyNames': {'pattern': '^[A-Za-z_][A-Za-z0-9_]*$'},
                 'additionalProperties': {'type': 'string', 'pattern': '^(0|[1-9][0-9]*)$'}}),
        ['encoding', 'nativeType', 'shape'])


def definitions(base):
    catalog = copy.deepcopy(V2.load(base / 'catalogs/WindowsFirewall.json'))
    layout = copy.deepcopy(V2.load(base / 'legacy-layouts.json')['WindowsFirewall'])
    catalog.update(schemaVersion='2.0.0', contractVersion=CONTRACT, state='READERS_ONLY', representationModel=MODEL)
    physical = {'anyOf': [{'type': ['string', 'boolean', 'null']},
                          {'type': 'array', 'items': {'type': ['string', 'null']}}]}
    for prop in catalog['properties']:
        key = prop['valuePointer'] == '/key'
        if not key:
            prop['valueSchema'] = copy.deepcopy(physical)
        prop.update(normalizerRef='lossless-native/v1', representationRefPolicy='ROW_OVERRIDE_THEN_DATASET_DEFAULT_REQUIRED',
            nullPolicy=dict(providerNull='BLOCK_ENTITY_IDENTITY' if key else 'PRESERVE_NULL',
                            interpretation='UNINTERPRETED', absentProperty='NO_VALUE_EXPLICIT_ABSENT_STATE'))
    for field in catalog['legacyRemainder']:
        field['valueSchema'] = copy.deepcopy(physical)
    refs = []
    for group in layout['groups']:
        for name, field in group['fields'].items():
            prefix = 'binding' if field['kind'] == 'BINDING_KEY' else 'legacy'
            refs.append(field.get('propertyId', f"{prefix}.{group['sourceId']}.{name}"))
    if len(refs) != len(set(refs)):
        raise ValueError('Duplicate field reference')
    return catalog, layout, refs


def schemas(base, catalog, refs):
    common = copy.deepcopy(V2.load(base / 'schemas/common.schema.json'))
    meta = copy.deepcopy(V2.load(base / 'schemas/property-catalog.schema.json'))
    rep = {'type': 'string', 'pattern': '^r[0-9a-f]{64}$'}
    mapping = {'type': 'object', 'propertyNames': {'enum': refs}, 'additionalProperties': rep}
    d = common['$defs'];d['nativeRepresentation'] = representation_schema()
    d['fieldException']['properties'].pop('nativeValue', None)
    d['fieldStates']['propertyNames'] = {'enum': refs}
    d['dataset']['properties']['representationDefaults'] = mapping
    d['dataset']['required'].append('representationDefaults')
    d['sourceRun']['properties']['representationEvidence'] = {'type': 'object', 'propertyNames': rep,
        'additionalProperties': V2.obj({'method': {'enum': ['CLR_METADATA', 'SYNTHETIC_DECLARATION']},
            'nativeProperties': {'type': 'array', 'items': {'type': 'string'}, 'minItems': 1}})}
    d['sourceRun']['required'].append('representationEvidence')
    d['envelope']['properties'].update(schemaVersion={'const': '3'}, identityAlgorithm={'const': 'WINSEC_FIREWALL_ENTITY_V2'},
        nativeRepresentations={'type': 'object', 'propertyNames': rep, 'additionalProperties': {'$ref': '#/$defs/nativeRepresentation'}})
    d['envelope']['required'] += ['identityAlgorithm', 'nativeRepresentations']
    schema = V2.generate(catalog)
    for dataset in schema['allOf'][1]['properties']['data']['properties'].values():
        row = dataset['allOf'][1]['properties']['items']['items']
        row['properties']['fieldRepresentations'] = mapping
        row['required'].append('fieldRepresentations')
    meta['properties'].update(schemaVersion={'const': '2.0.0'}, state={'const': 'READERS_ONLY'}, representationModel={'const': MODEL})
    meta['required'].append('representationModel')
    p = meta['$defs']['property']['properties']
    p['representationRefPolicy'] = {'const': 'ROW_OVERRIDE_THEN_DATASET_DEFAULT_REQUIRED'}
    meta['$defs']['property']['required'].append('representationRefPolicy')
    p['nullPolicy'] = V2.obj(dict(providerNull={'enum': ['PRESERVE_NULL', 'BLOCK_ENTITY_IDENTITY']},
        interpretation={'const': 'UNINTERPRETED'}, absentProperty={'const': 'NO_VALUE_EXPLICIT_ABSENT_STATE'}))
    return common, schema, meta


def build(base, output):
    base, output = base.resolve(), output.absolute()
    V2.check(base)
    for path in [output, *output.parents]:
        if path.is_symlink() or (hasattr(os.path, 'isjunction') and os.path.isjunction(path)):
            raise ValueError('Reparse paths are forbidden')
    # Resolve both paths so Windows short names and parent segments compare consistently.
    output = output.resolve()
    if output.exists() or output.is_relative_to(base):
        raise ValueError('Use a new package directory outside the immutable base package')
    catalog, layout, refs = definitions(base)
    common, schema, meta = schemas(base, catalog, refs)
    source_ids = {g['sourceId'] for g in layout['groups']}
    all_sources = V2.load(base / 'sources.json')
    all_sources['sources'] = {k: v for k, v in all_sources['sources'].items() if k in source_ids}
    metadata = V2.load(base / 'metadata.json')
    metadata.update(representationModel=MODEL, readerEvidenceVersion='3', canonicalWriterEnabled=False)
    metadata.setdefault('normalizers', {})['lossless-native/v1'] = {
        'runtimeModel': MODEL, 'operation': 'PURE_VALUE_TRANSFORM', 'writerEnabled': False}
    files = {'catalogs/WindowsFirewall.json': catalog, 'legacy-layouts.json': {'WindowsFirewall': layout},
             'schemas/common.schema.json': common, 'schemas/WindowsFirewall.schema.json': schema,
             'schemas/property-catalog.schema.json': meta, 'sources.json': all_sources, 'metadata.json': metadata,
             'schemas/manifest-context.schema.json': V2.load(base / 'schemas/manifest-context.schema.json')}
    output.mkdir(parents=True, exist_ok=False)
    for name, value in files.items():
        V2.write(output / name, value)
    V2.write(output / 'release.json', dict(id='winsec.technical-evidence', version=VERSION,
        state='READERS_ONLY', evidenceVersion='3', basePackageDigest=V2.sha(base / 'release.json'),
        files={name: V2.sha(output / name) for name in sorted(files)}))
    return check(output)


def check(root):
    release = V2.load(root / 'release.json')
    if release['evidenceVersion'] != '3' or release['state'] != 'READERS_ONLY':
        raise ValueError('Unsupported package purpose')
    for name, sha in release['files'].items():
        if Path(name).is_absolute() or ':' in name or '\\' in name or any(p in ('', '.', '..') for p in name.split('/')):
            raise ValueError('Unsafe package path')
        path = root / name
        if path.is_symlink() or V2.sha(path) != sha:
            raise ValueError('Package file hash mismatch')
    V2.check_refs(root, [root / name for name in release['files']])
    catalog = V2.load(root / 'catalogs/WindowsFirewall.json')
    if catalog['contractVersion'] != CONTRACT or catalog['representationModel'] != MODEL:
        raise ValueError('Catalog model mismatch')
    metadata = V2.load(root / 'metadata.json')
    if metadata.get('canonicalWriterEnabled') is not False:
        raise ValueError('Readers-only package cannot enable a writer')
    layout = V2.load(root / 'legacy-layouts.json')['WindowsFirewall']
    refs = []
    for group in layout['groups']:
        for name, field in group['fields'].items():
            prefix = 'binding' if field['kind'] == 'BINDING_KEY' else 'legacy'
            refs.append(field.get('propertyId', f"{prefix}.{group['sourceId']}.{name}"))
    expected = V2.generate(catalog)
    mapping = {'type': 'object', 'propertyNames': {'enum': refs},
               'additionalProperties': {'type': 'string', 'pattern': '^r[0-9a-f]{64}$'}}
    for dataset in expected['allOf'][1]['properties']['data']['properties'].values():
        row = dataset['allOf'][1]['properties']['items']['items']
        row['properties']['fieldRepresentations'] = mapping
        row['required'].append('fieldRepresentations')
    if expected != V2.load(root / 'schemas/WindowsFirewall.schema.json'):
        raise ValueError('Generated schema drift')
    return dict(valid=True, evidenceVersion='3', contract=CONTRACT, properties=len(catalog['properties']),
                packageFiles=len(release['files']), writerEnabled=False, digest=V2.sha(root / 'release.json'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', type=Path)
    parser.add_argument('--package', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build(args.base, args.package) if args.base else check(args.package), sort_keys=True))
