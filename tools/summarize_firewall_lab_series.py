"""Summarize saved bounded Firewall lab aggregates offline; never collect Windows data."""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import math
from pathlib import Path
import re
import statistics

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location('winsec_saved_firewall_analysis', Path(__file__).with_name('analyze_firewall_lab_report.py'))
_ANALYZER = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_ANALYZER)
analyze, count, duration, output_directory = (_ANALYZER.analyze, _ANALYZER.count, _ANALYZER.duration, _ANALYZER.output_directory)
REQUIRED_ARTIFACTS = {'probe', 'validationHelper', 'fidelityHelper', 'module', 'contract',
                      'semantics', 'reader', 'netSecurityDefinition', 'netSecurityTypes'}
COMMANDS = {'Get-NetFirewallProfile', 'Get-NetFirewallRule', 'Get-NetFirewallPortFilter',
            'Get-NetFirewallAddressFilter', 'Get-NetFirewallApplicationFilter', 'Get-NetFirewallServiceFilter'}
OS_FIELDS = ('edition', 'build', 'ubr', 'displayVersion', 'architecture', 'installationType', 'status', 'warningCount')
METRICS = ('elapsedMs', 'nativeQueryMs', 'associationCheckMs', 'allowlistedSizeEstimationMs',
           'sampledPeakWorkingSetBytes', 'estimatedAllowlistedLegacyJsonBytes')


def digest(value):
    if not isinstance(value, str) or not re.fullmatch('[0-9a-f]{64}', value):
        raise ValueError('Expected lowercase SHA-256')
    return value


def token(value):
    if not isinstance(value, str) or not re.fullmatch('[A-Za-z0-9_-]{1,64}', value):
        raise ValueError('Expected opaque process/session reference')
    return value


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def fingerprint(value):
    return hashlib.sha256(canonical(value).encode('utf-8')).hexdigest()


def strict_load(raw):
    if len(raw) > 32 * 1024 * 1024:
        raise ValueError('Aggregate exceeds 32 MiB input limit')
    def pairs(entries):
        result = {}
        for key, value in entries:
            if key in result:
                raise ValueError('Duplicate JSON key')
            result[key] = value
        return result
    def constant(value):
        raise ValueError('Nonfinite JSON constant')
    return json.loads(raw.decode('utf-8-sig'), object_pairs_hook=pairs, parse_constant=constant)


def stats(values):
    ordered = sorted(duration(value, 'series metric') for value in values)
    return {'n': len(ordered), 'median': statistics.median(ordered), 'min': ordered[0], 'max': ordered[-1],
            'p95': ordered[math.ceil(.95 * len(ordered)) - 1] if len(ordered) >= 20 else None}


def sample_context(report, artifacts):
    os = {key: report['os'].get(key) for key in OS_FIELDS}
    complete = all(value is not None for value in os.values())
    if os['ubr'] is not None:
        count(os['ubr'], 'UBR')
    if os['warningCount'] is not None:
        count(os['warningCount'], 'OS warning count')
    for key in ('edition', 'displayVersion', 'architecture'):
        if os[key] is not None and (not isinstance(os[key], str) or not os[key]):
            raise ValueError('Invalid OS context')
    capabilities = report['capabilities']
    complete = complete and set(capabilities) == COMMANDS
    # Keep command metadata in the fingerprint; neither raw provider rows nor identifiers.
    for entry in capabilities.values():
        if entry.get('module') != 'NetSecurity' or not re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,3}', entry.get('moduleVersion', '')):
            raise ValueError('Invalid NetSecurity module context')
    context = {'os': os, 'powerShell': report['powerShell'], 'capabilities': capabilities,
               'artifacts': artifacts, 'packageDigest': report['packageDigest']}
    return context, bool(complete and os['status'] == 'COMPLETED' and os['warningCount'] == 0)


def summarize(manifest, reports, catalog, layout):
    """Pure review. Process/session references and hashes are operator declarations, not attestation."""
    if manifest.get('kind') != 'WINSEC_FIREWALL_SERIES_1':
        raise ValueError('Unsupported series manifest')
    package = digest(manifest['packageDigest'])
    entries = manifest['samples']
    if not isinstance(entries, list) or not 1 <= len(entries) <= 1000:
        raise ValueError('Series requires between 1 and 1000 samples')
    cells, excluded, samples = {}, [], []
    used_hashes, cold_processes, warmups, warmed_processes = set(), set(), set(), {}
    for index, entry in enumerate(entries):
        sha = digest(entry['sha256'])
        if sha in used_hashes:
            raise ValueError('Duplicate report cannot increase sample count')
        used_hashes.add(sha)
        if sha not in reports:
            raise ValueError('Series report is missing')
        report = reports[sha]
        if report.get('packageDigest') != package:
            raise ValueError('Exact technical package digest mismatch')
        phase = entry['phase']
        if phase not in ('PROCESS_COLD', 'WARMUP', 'SESSION_WARM'):
            raise ValueError('Unknown series phase')
        if report.get('sampleKind') != ('Cold' if phase == 'PROCESS_COLD' else 'Warm'):
            raise ValueError('Series phase differs from recorded sample kind')
        process, session = token(entry['processRef']), token(entry['sessionRef'])
        if phase == 'PROCESS_COLD':
            if process in cold_processes or process in warmed_processes:
                raise ValueError('Process-cold samples require a new process')
            cold_processes.add(process)
        else:
            if process in cold_processes or process in warmed_processes and warmed_processes[process] != session:
                raise ValueError('Warm session/process identity mismatch')
            warmed_processes[process] = session
        artifacts = entry['artifacts']
        if not isinstance(artifacts, dict) or not REQUIRED_ARTIFACTS <= set(artifacts):
            raise ValueError('Missing fixed-code/provider-definition hashes')
        for name, value in artifacts.items():
            token(name); digest(value)
        reviewed = analyze(report, catalog, layout)
        context, complete = sample_context(report, artifacts)
        context_ref = fingerprint(context)
        warm_key = (context_ref, process, session)
        order = report.get('storeOrder')
        if order not in ('ActiveFirst', 'PersistentFirst'):
            raise ValueError('Store order must have been recorded')
        expected = ['ActiveStore', 'PersistentStore'] if order == 'ActiveFirst' else ['PersistentStore', 'ActiveStore']
        if [m['policyStore'] for m in report['measurements']] != expected:
            raise ValueError('Recorded store order differs from measurements')
        report_reasons = [] if complete else ['INCOMPLETE_OR_PARTIAL_CONTEXT']
        for m in report['measurements']:
            if m.get('mode') not in ('Standard', 'Deep'):
                raise ValueError('Recorded lab mode is missing')
            if m.get('status') not in ('COMPLETED', 'PARTIAL', 'ERROR'):
                raise ValueError('Invalid measurement status')
            if m.get('limitState') not in ('WITHIN_LIMIT', 'ITEM_LIMIT', 'TIME_LIMIT'):
                raise ValueError('Invalid sample limit state')
            for name in ('profilesObserved', 'filtersObserved', 'identityCollisions', 'identityUnavailable',
                         'filterKeyCollisions', 'filterIdentityMissing', 'complexFieldsOmittedFromEstimate'):
                count(m[name], name)
            for values in (m['associations'], m['failures'], m['uniqueFiltersObserved']):
                for n in values.values():
                    count(n, 'aggregate counter')
            if m['status'] == 'ERROR' or m['failures'] or m['limitState'] == 'TIME_LIMIT':
                report_reasons.append('QUERY_ERROR_OR_TIMEOUT')
            if any(q['status'] != 'SUCCEEDED' for q in m['stageTimings']['nativeQueries']):
                report_reasons.append('QUERY_ERROR_OR_TIMEOUT')
            if m.get('profilesQueryStatus') != 'SUCCEEDED' or m.get('rulesQueryStatus') != 'SUCCEEDED':
                report_reasons.append('QUERY_ERROR_OR_TIMEOUT')
            outcomes = Counter(row['outcome'] for row in m['associationLedger'] if row['outcome'] != 'ASSOCIATION_QUERY_FAILED')
            if dict(outcomes) != {key: value for key, value in m['associations'].items() if value}:
                raise ValueError('Association summary differs from query ledger')
        report_reasons = sorted(set(report_reasons))
        if phase == 'WARMUP':
            if not report_reasons:
                warmups.add(warm_key)
            report_reasons.append('WARMUP_EXCLUDED')
        elif phase == 'SESSION_WARM' and warm_key not in warmups:
            raise ValueError('Warm sample needs a successful prior warmup in the same context and process')
        sample_ref = 's' + str(index)
        samples.append({'ref': sample_ref, 'sha256': sha, 'contextRef': context_ref,
                        'phase': phase, 'included': not report_reasons})
        if report_reasons:
            excluded.append({'sampleRef': sample_ref, 'reasons': report_reasons})
            continue
        for measurement, reviewed_store in zip(report['measurements'], reviewed['stores']):
            # A population signature is counts only. It never proves identical entities.
            population = {name: measurement[name] for name in ('profilesObserved', 'rulesObserved', 'filtersObserved',
                'uniqueFiltersObserved', 'associations', 'identityCollisions', 'identityUnavailable',
                'filterKeyCollisions', 'filterIdentityMissing', 'complexFieldsOmittedFromEstimate')}
            cell = {'contextRef': context_ref, 'phase': phase, 'storeOrder': order,
                    'policyStore': measurement['policyStore'], 'mode': measurement['mode'],
                    'sampleLimit': measurement['sampleLimit'], 'limitState': measurement['limitState'],
                    'status': measurement['status'], 'population': population,
                    'queryWorkload': {name: {'calls': data['calls'], 'returned': data['returned']}
                                      for name, data in reviewed_store['queryOperations'].items()},
                    # Session warm samples from separate processes are never pooled.
                    'sessionRef': session if phase == 'SESSION_WARM' else None,
                    'processRef': process if phase == 'SESSION_WARM' else None}
            key = fingerprint(cell)
            if key not in cells:
                cells[key] = {'cell': cell, 'context': context, 'sampleRefs': [], 'values': [], 'queries': []}
            for name in METRICS:
                duration(reviewed_store[name], name)
            cells[key]['sampleRefs'].append(sample_ref)
            cells[key]['values'].append(reviewed_store)
            cells[key]['queries'].append(reviewed_store['queryOperations'])
    rows = []
    for key, cell in sorted(cells.items()):
        operations = sorted(set().union(*(set(q) for q in cell['queries'])))
        # Missing operations are not replaced with zero. Do not combine a different query workload.
        if any(set(q) != set(operations) for q in cell['queries']):
            raise ValueError('Query workload changed inside a comparable cell')
        metrics = {name: stats([value[name] for value in cell['values']]) for name in METRICS}
        query_metrics = {name: {'elapsedMs': stats([q[name]['elapsedMs'] for q in cell['queries']]),
                               'calls': stats([q[name]['calls'] for q in cell['queries']])} for name in operations}
        rows.append({'cellRef': key, **cell['cell'], 'context': cell['context'], 'sampleRefs': cell['sampleRefs'],
                     'metrics': metrics, 'queryMetrics': query_metrics, 'canonicalStageMs': {
                         name: None for name in ('normalization', 'validation', 'projection', 'serialization')}})
    return {'kind': 'WINSEC_FIREWALL_SERIES_REVIEW_1', 'packageDigest': package, 'samples': samples,
            'excluded': excluded, 'cells': rows, 'counts': dict(Counter(e['phase'] for e in entries)),
            'writerReady': False, 'windowsValidated': 0, 'newNativeQueriesPerformed': False,
            'provenance': 'OPERATOR_DECLARED_HASHES_AND_PROCESS_REFERENCES_NOT_BINARY_ATTESTATION',
            'limitations': ['Cold means new process, not cold OS/provider caches.',
                'Warmups are excluded. Store order, context, process/session and population counts remain separate.',
                'Equal population counts do not prove equal rules or filters.',
                'p95 uses nearest rank only with n>=20 in one cell; missing measurements remain null.',
                'Byte counts estimate legacy JSON; working set is sampled, not a canonical capture or continuous peak.',
                'A summary does not establish native normalization, roundtrip fidelity or writer approval.']}


def load_series(manifest_path):
    manifest_path = manifest_path.resolve()
    if manifest_path == ROOT or ROOT in manifest_path.parents:
        raise ValueError('Native series manifest must remain outside the repository')
    manifest = strict_load(manifest_path.read_bytes())
    reports = {}
    for entry in manifest['samples']:
        name = entry['file']
        if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_-][A-Za-z0-9_.-]*\.json', name):
            raise ValueError('Report must be a plain JSON filename beside the manifest')
        path = manifest_path.parent / name
        if path.is_symlink() or path.resolve().parent != manifest_path.parent:
            raise ValueError('Report must remain beside the external manifest without links')
        raw = path.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        if sha != entry['sha256']:
            raise ValueError('Report SHA-256 mismatch')
        reports[sha] = strict_load(raw)
    return manifest, reports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--package', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location('winsec_package', Path(__file__).with_name('evidence_package.py'))
    package_tool = importlib.util.module_from_spec(spec); spec.loader.exec_module(package_tool)
    package_tool.check(args.package)
    manifest, reports = load_series(args.manifest)
    if manifest['packageDigest'] != hashlib.sha256((args.package / 'release.json').read_bytes()).hexdigest():
        raise ValueError('Exact technical package digest mismatch')
    catalog = strict_load((args.package / 'catalogs/WindowsFirewall.json').read_bytes())
    layout = strict_load((args.package / 'legacy-layouts.json').read_bytes())['WindowsFirewall']
    result = summarize(manifest, reports, catalog, layout)
    output = output_directory(args.output, ROOT)
    (output / 'SERIES.json').write_text(json.dumps(result, indent=2, allow_nan=False) + '\n', encoding='utf-8')
    lines = ['# Serie de laboratorio Firewall: revisión offline', '',
             'Writer: NO LISTO. Sin consultas nuevas ni promoción WINDOWS_VALIDATED.', '',
             '| Fase | Orden | Almacén | n | Mediana ms | p95 ms |', '|---|---|---|---:|---:|---:|']
    for cell in result['cells']:
        metric = cell['metrics']['elapsedMs']
        lines.append(f"| {cell['phase']} | {cell['storeOrder']} | {cell['policyStore']} | {metric['n']} | {metric['median']} | {metric['p95']} |")
    lines += ['', 'Cada fila pertenece a una celda separada de SERIES.json; no mezclar contextos iguales solo en apariencia.',
              'Muestras excluidas: ' + str(len(result['excluded'])) + '.', '', *result['limitations']]
    (output / 'REPORT.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('PASS: offline series summary outside repository; writer remains blocked')


if __name__ == '__main__':
    main()
