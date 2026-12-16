"""Generate isolated registry PILOT schemas/catalogs, never evidence or active packages."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path

DEFINITIONS = Path(__file__).with_name('registry-pilot-definitions.json')
COLLECTORS = ('UAC', 'SystemHardening', 'SmartScreen')


def load_definitions():
    model = json.loads(DEFINITIONS.read_text(encoding='utf8'))
    if model['canonicalWriterEnabled'] is not False or model['state'] != 'SYNTHETIC_DESIGN_ONLY':
        raise ValueError('Only the isolated synthetic design is permitted')
    sources = {s['id']: s for s in model['sources']}
    ids = [p['id'] for p in model['properties']]
    if len(sources) != 9 or len(model['sources']) != 9 or len(ids) != 30 or len(set(ids)) != 30:
        raise ValueError('Expected nine sources and thirty stable properties')
    for source in sources.values():
        if source['collector'] not in COLLECTORS or not source['path'].startswith('HKLM:\\') or '\\\\' in source['path']:
            raise ValueError('Only fixed machine paths are permitted')
        if source['scope'] != 'MACHINE' or source['nativeQueriesImplemented'] is not False:
            raise ValueError('No acquisition or user scope in this prototype')
        fields = [p['nativeProperty'] for p in model['properties'] if p['sourceRef'] == source['id']]
        if fields != source['valueNames'] or len(set(fields)) != len(fields):
            raise ValueError('Property/source allowlists diverged')
    for prop in model['properties']:
        if prop['sourceRef'] not in sources or prop['collector'] != sources[prop['sourceRef']]['collector']:
            raise ValueError('Invalid property provenance')
        if prop['development'] != {'specification': 'DRAFT', 'implementation': 'SIMULATOR_ONLY', 'validation': 'NATIVE_NOT_RUN'}:
            raise ValueError('Native validation is not granted by this generator')
    return model


def obj(properties, required=None):
    return {'type': 'object', 'properties': properties, 'required': list(properties) if required is None else required,
            'additionalProperties': False}


def schema(collector, model=None):
    model = model or load_definitions()
    sources = [s for s in model['sources'] if s['collector'] == collector]
    if not sources:
        raise ValueError('Unknown collector')
    ref = {'type': 'string', 'pattern': '^r[0-9a-f]{64}$'}
    physical = {'anyOf': [{'type': ['string', 'boolean', 'null']}, {'type': 'array', 'items': {'type': ['string', 'null']}}]}
    field = {'oneOf': [obj({'availability': {'const': 'COLLECTED'}, 'quality': {'const': 'UNINTERPRETED'},
                          'reason': {'enum': ['CONFIGURATION_NOT_INTERPRETED', 'PROVIDER_RETURNED_NULL']},
                          'registryKind': {'type': 'string', 'pattern': '^[A-Za-z][A-Za-z0-9]{0,63}$'}, 'representationRef': ref}),
                       obj({'availability': {'enum': ['ABSENT', 'UNAVAILABLE']}, 'quality': {'const': 'UNKNOWN'},
                            'reason': {'enum': ['VALUE_NOT_PRESENT', 'KEY_NOT_PRESENT', 'SOURCE_ERROR', 'SOURCE_NOT_SUPPLIED',
                                                'SOURCE_NOT_APPLICABLE', 'PROPERTY_READ_FAILED', 'REPRESENTATION_UNSUPPORTED']}})]}
    integer_types = ['System.' + t for t in ('Byte', 'SByte', 'Int16', 'UInt16', 'Int32', 'UInt32', 'Int64', 'UInt64')]
    representation = {'oneOf': [obj({'encoding': {'const': 'INTEGER'}, 'nativeType': {'enum': integer_types}, 'shape': {'const': 'SCALAR'}}),
        obj({'encoding': {'const': 'LITERAL'}, 'nativeType': {'type': 'null'}, 'shape': {'const': 'NULL'}}),
        obj({'encoding': {'const': 'LITERAL'}, 'nativeType': {'enum': ['System.String', 'System.Boolean']}, 'shape': {'const': 'SCALAR'}}),
        obj({'encoding': {'const': 'LITERAL'}, 'nativeType': {'enum': ['System.String[]', 'System.Object[]']}, 'shape': {'const': 'ARRAY'}})]}
    runs, datasets = {}, {}
    run_id = {'type': 'string', 'pattern': '^[A-Za-z0-9_-]{1,64}$'}
    for source in sources:
        props = [p for p in model['properties'] if p['sourceRef'] == source['id']]
        runs[source['id']] = obj({'definitionRef': {'const': source['id']}, 'runId': run_id,
            'scope': {'const': 'MACHINE'}, 'registryView': {'const': 'Registry64'},
            'keyPresence': {'enum': ['PRESENT', 'ABSENT', 'UNKNOWN']},
            'status': {'enum': ['COMPLETED', 'PARTIAL', 'ERROR', 'NOT_APPLICABLE']},
            'warnings': {'type': 'array', 'items': {'enum': ['SOURCE_WARNING', 'PROPERTY_READ_FAILED', 'REPRESENTATION_UNSUPPORTED']}},
            'provenance': {'const': 'SYNTHETIC_DECLARATION_ONLY'}})
        datasets[source['id']] = obj({'sourceRef': {'const': source['id']},
            'values': obj({p['nativeProperty']: physical for p in props}, []),
            'fieldStates': obj({p['id']: field for p in props})})
    result = obj({'kind': {'const': 'WINSEC_REGISTRY_PILOT_1'}, 'contractVersion': {'const': model['version']},
        'state': {'const': 'EXPERIMENTAL_NOT_A_SNAPSHOT'}, 'collector': {'const': collector}, 'runId': run_id,
        'definitionsSha256': {'const': hashlib.sha256(DEFINITIONS.read_bytes()).hexdigest()},
        'status': {'enum': ['COMPLETED', 'PARTIAL', 'ERROR', 'NOT_APPLICABLE']},
        'os': obj({'family': {'const': 'Windows11'}, 'productType': {'const': 1}, 'build': {'type': 'integer', 'minimum': 22000},
                   'displayVersion': {'type': ['string', 'null']}, 'ubr': {'type': ['integer', 'null'], 'minimum': 0},
                   'installationType': {'type': ['string', 'null']}}),
        'representations': {'type': 'object', 'propertyNames': ref, 'additionalProperties': representation},
        'sourceRuns': obj(runs), 'datasets': obj(datasets)})
    result['$schema'] = 'https://json-schema.org/draft/2020-12/schema'
    return result


def artifacts():
    model = load_definitions()
    files = {'metadata.json': {k: v for k, v in model.items() if k not in ('sources', 'properties')}, 'sources.json': model['sources']}
    for collector in COLLECTORS:
        files[f'catalogs/{collector}.json'] = {'collector': collector, 'contractVersion': model['version'],
            'state': 'DRAFT_NOT_ACTIVE', 'properties': [copy.deepcopy(p) for p in model['properties'] if p['collector'] == collector]}
        files[f'schemas/{collector}.schema.json'] = schema(collector, model)
    return files


def encoded(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2) + '\n').encode('utf8')


def build(output):
    output = Path(output).absolute()
    if output.exists():
        raise ValueError('Use a new isolated proposal directory; no in-place rebuild')
    for path in (output, *output.parents):
        if path.is_symlink() or (hasattr(os.path, 'isjunction') and os.path.isjunction(path)):
            raise ValueError('Reparse paths are forbidden')
        if (path / 'release.json').exists():
            raise ValueError('Do not write inside an existing evidence package')
    for name, value in artifacts().items():
        path = output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(encoded(value))
    return check(output)


def check(output):
    output = Path(output)
    hashes = {}
    for name, value in artifacts().items():
        raw = (output / name).read_bytes()
        if raw != encoded(value):
            raise ValueError('Proposal drift: ' + name)
        hashes[name] = hashlib.sha256(raw).hexdigest()
    return {'valid': True, 'kind': 'REGISTRY_PILOT_PROPOSAL_NOT_EVIDENCE_PACKAGE',
            'properties': 30, 'sources': 9, 'writerEnabled': False, 'nativeQueries': False, 'files': hashes}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--build', action='store_true')
    options = parser.parse_args()
    print(json.dumps(build(options.output) if options.build else check(options.output), sort_keys=True))
