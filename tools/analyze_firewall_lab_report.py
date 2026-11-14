"""Review saved aggregate lab reports offline. Never query Windows or write snapshots."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path


OPERATIONS = {'fwPorts': 'Ports', 'fwAddresses': 'Addresses',
              'fwApplication': 'Application', 'fwService': 'Service'}


def analyze(report, catalog, layout):
    if report.get('reportKind') != 'FIREWALL_LAB_AGGREGATE' or not report.get('elevated'):
        raise ValueError('Expected elevated aggregate Firewall lab report')
    runtime = report['powerShell']
    if not runtime['version'].startswith('5.1.') or runtime['processBitness'] != 64:
        raise ValueError('Native lab runtime must be Windows PowerShell 5.1 x64')
    if report['os']['build'] < 22000 or report['os']['installationType'] != 'Client':
        raise ValueError('Unsupported saved Windows context')
    if not report.get('authorization', {}).get('explicitHostMatch') or report.get('writerActivated'):
        raise ValueError('Authorization/writer state mismatch')
    properties = {x['id']: x for x in catalog['properties']}
    stores, matrix, extras = [], [], []
    seen = set()
    for m in report['measurements']:
        store = m['policyStore']
        if store not in ('ActiveStore', 'PersistentStore') or store in seen:
            raise ValueError('Unexpected or duplicate PolicyStore')
        seen.add(store)
        if not 1 <= m['sampleLimit'] <= 25 or m['rulesObserved'] > m['sampleLimit']:
            raise ValueError('Sample exceeds authorized scope')
        queries = m['stageTimings']['nativeQueries']
        for row in m['associationLedger']:
            if not 0 <= row['ruleOrdinal'] < m['rulesObserved'] or row['source'] not in OPERATIONS:
                raise ValueError('Invalid association ledger reference')
            if row['method'] != 'AssociatedNetFirewallRule':
                raise ValueError('Unverified association method')
            forward = row['forwardQueryIndex']
            if not isinstance(forward, int) or not 0 <= forward < len(queries):
                raise ValueError('Missing forward query')
            if queries[forward]['operation'] != OPERATIONS[row['source']] or queries[forward]['policyStore'] != store:
                raise ValueError('Forward query mismatch')
            reverse = row.get('reverseQueryIndex')
            if reverse is not None:
                if not isinstance(reverse, int) or not 0 <= reverse < len(queries):
                    raise ValueError('Missing reverse query')
                if queries[reverse]['operation'] != 'Reverse' + OPERATIONS[row['source']] or queries[reverse]['policyStore'] != store:
                    raise ValueError('Reverse query mismatch')
            if row['outcome'] == 'API_ASSOCIATION_CONFIRMED':
                if reverse is None or any(queries[i]['status'] != 'SUCCEEDED' or queries[i]['returned'] != 1 for i in (forward, reverse)):
                    raise ValueError('Confirmed association lacks successful 1:1 queries')
        operations = {}
        for q in queries:
            if q['policyStore'] != store or q['elapsedMs'] < 0:
                raise ValueError('Invalid query metadata')
            group = operations.setdefault(q['operation'], {'calls': 0, 'elapsedMs': 0, 'returned': 0, 'failures': 0})
            group['calls'] += 1; group['elapsedMs'] += q['elapsedMs']
            group['returned'] += q['returned'] or 0; group['failures'] += q['status'] != 'SUCCEEDED'
        for g in layout['groups']:
            source = g['sourceId']; observation = m['nativeTypeObservations'].get(source)
            for field, destination in g['fields'].items():
                info = observation['fields'].get(field) if observation else None
                if info:
                    if info['present'] + info['absent'] != observation['records'] or info['null'] > info['present']:
                        raise ValueError('Inconsistent native field presence counts')
                    if sum(info['clrTypes'].values()) != info['present'] - info['null']:
                        raise ValueError('Inconsistent CLR observation counts')
                prop = properties.get(destination.get('propertyId'))
                matrix.append({'policyStore': store, 'source': source, 'legacyField': field,
                               'destination': destination['kind'], 'propertyId': destination.get('propertyId'),
                               'inventoryStage': 'CATALOGED' if prop else 'IDENTIFIED',
                               'development': prop.get('development') if prop else None,
                               'canonicalValueSchema': prop.get('valueSchema') if prop else None,
                               'observation': info, 'declaredCimType': observation.get('declaredCimTypes', {}).get(field) if observation else None,
                               'observationState': 'OBSERVED_BY_PROBE' if info else 'NOT_OBSERVED',
                               'normalizationState': 'PENDING', 'windowsValidated': False})
            if observation:
                for field, kind in observation.get('declaredCimTypes', {}).items():
                    if field not in g['fields']:
                        extras.append({'policyStore': store, 'source': source, 'field': field,
                                       'declaredCimType': kind, 'stage': 'IDENTIFIED',
                                       'aliasPrivacyUtilityReview': 'PENDING', 'valuesCollected': False,
                                       'windowsValidated': False})
        stores.append({k: m.get(k) for k in ('policyStore', 'status', 'rulesObserved', 'filtersObserved',
                      'profilesObserved', 'limitState', 'elapsedMs', 'associations', 'failures',
                      'identityCollisions', 'identityUnavailable', 'filterKeyCollisions', 'filterIdentityMissing',
                      'sampledPeakWorkingSetBytes', 'estimatedAllowlistedLegacyJsonBytes', 'complexFieldsOmittedFromEstimate')})
        stores[-1].update(queryCount=len(queries), queryOperations=operations,
                          associationCheckMs=m['stageTimings']['associationCheckMs'],
                          allowlistedSizeEstimationMs=m['stageTimings']['allowlistedSizeEstimationMs'],
                          canonicalProcessingState=m['stageTimings']['canonicalProcessingState'])
        # Missing stages remain null. Neither zero nor synthetic timing can stand
        # in for a native normalization/validation/serialization measurement.
        stores[-1]['canonicalStageMs'] = {name: m['stageTimings'].get(name) for name in (
            'canonicalNormalizationMs', 'canonicalValidationMs', 'legacyProjectionMs', 'canonicalSerializationMs')}
        stores[-1]['nativeQueryMs'] = sum(q['elapsedMs'] for q in queries)
    if seen != {'ActiveStore', 'PersistentStore'}:
        raise ValueError('Both approved stores must be reported')
    findings = []
    for row in matrix:
        info = row['observation']
        if not info:
            continue
        codes = []
        if row['source'] == 'fwApplication' and row['legacyField'] == 'Package' and info['null']:
            codes.append('PRESENT_NULL_REQUIRES_LEGACY_NULL_PROVENANCE')
        if row['source'] == 'fwRules' and row['legacyField'] == 'Service' and info['absent']:
            codes.append('RULE_SERVICE_ABSENT_KEEP_SEPARATE_FROM_FILTER')
        if row['source'] == 'fwRules' and row['legacyField'] == 'Profile' and info['otherRepresentations']:
            codes.append('PROFILE_LITERAL_NOT_RECOGNIZED_RAW_VALUE_NOT_EXPORTED')
        if row['declaredCimType'] and row['declaredCimType'].endswith('Array') and 'System.String' in info['clrTypes']:
            codes.append('CIM_ARRAY_VS_ADAPTED_SCALAR_REQUIRES_ROUNDTRIP_REVIEW')
        for code in codes:
            findings.append({'policyStore': row['policyStore'], 'source': row['source'],
                             'field': row['legacyField'], 'code': code})
    return {'os': report['os'], 'powerShell': runtime, 'sampleKind': report.get('sampleKind'),
            'generatedAtUtc': report.get('generatedAtUtc'), 'stores': stores,
            'propertyMatrix': matrix, 'additionalDeclaredProperties': extras, 'findings': findings,
            'moduleVersions': {k: v['moduleVersion'] for k, v in report['capabilities'].items()},
            'writerReady': False, 'windowsValidated': 0,
            'limitations': ['Saved metadata review is not cryptographic attestation of the provider.',
                            'CIM declared types, adapted CLR types and legacy JSON representations differ.',
                            'No per-rule native identifiers were persisted; cross-store identity equivalence is unproved.',
                            'No canonical normalization, validation or historical round-trip has run on native values.',
                            'Both samples may be labelled Cold; do not infer Warm measurements or production percentiles.']}


def output_directory(path, repository):
    resolved = path.resolve()
    if resolved == repository.resolve() or repository.resolve() in resolved.parents:
        raise ValueError('Native analysis must remain outside the repository')
    resolved.mkdir(parents=True, exist_ok=False)
    return resolved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package', required=True, type=Path)
    parser.add_argument('--reports', required=True, nargs='+', type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    package_tool = Path(__file__).with_name('evidence_package.py')
    spec = importlib.util.spec_from_file_location('winsec_package_verifier', package_tool)
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    verifier.check(args.package)
    load = verifier.load
    catalog = load(args.package / 'catalogs/WindowsFirewall.json')
    layout = load(args.package / 'legacy-layouts.json')['WindowsFirewall']
    package_digest = hashlib.sha256((args.package / 'release.json').read_bytes()).hexdigest()
    results = []
    for file in args.reports:
        report = load(file)
        if report['packageDigest'] != package_digest:
            raise ValueError('Exact technical package digest mismatch')
        result = analyze(report, catalog, layout)
        result['source'] = {'file': file.name, 'sha256': hashlib.sha256(file.read_bytes()).hexdigest(), 'bytes': file.stat().st_size}
        results.append(result)
    root = Path(__file__).resolve().parents[1]
    output = output_directory(args.output, root)
    (output / 'ANALYSIS.json').write_text(json.dumps({'kind': 'OFFLINE_REVIEW_OF_NATIVE_LAB_REPORTS',
                 'newNativeQueriesPerformed': False, 'packageDigest': package_digest, 'reports': results}, indent=2) + '\n', encoding='utf-8')
    lines = ['# Revisión offline de muestras nativas WindowsFirewall', '',
             'Writer: NO LISTO. Ninguna propiedad se promueve automáticamente a WINDOWS_VALIDATED.', '',
             '| Archivo | Etiqueta | Almacén | Estado | Reglas | Filtros | Asociaciones confirmadas | Tiempo ms |',
             '|---|---|---|---|---:|---:|---:|---:|']
    for r in results:
        for m in r['stores']:
            lines.append(f"| {r['source']['file']} | {r['sampleKind']} | {m['policyStore']} | {m['status']} | {m['rulesObserved']} | {m['filtersObserved']} | {m['associations'].get('API_ASSOCIATION_CONFIRMED', 0)} | {m['elapsedMs']:.2f} |")
    for r in results:
        lines += ['', '## Contexto: ' + r['source']['file'], '',
                  json.dumps(r['os'], ensure_ascii=False) + '; ' + json.dumps(r['powerShell']),
                  '', 'NetSecurity: ' + ', '.join(sorted(set(r['moduleVersions'].values()))) + '.',
                  'SHA-256 original: ' + r['source']['sha256'] + '.',
                  '', '| Almacén | Operación | Llamadas | Tiempo acumulado ms | Devueltos | Fallos |',
                  '|---|---|---:|---:|---:|---:|']
        for m in r['stores']:
            for name, query in m['queryOperations'].items():
                lines.append(f"| {m['policyStore']} | {name} | {query['calls']} | {query['elapsedMs']:.2f} | {query['returned']} | {query['failures']} |")
        lines += ['', '| Almacén | Consultas ms | Comprobación de asociaciones ms | Estimación JSON legado ms | Etapas canónicas |',
                  '|---|---:|---:|---:|---|']
        for m in r['stores']:
            lines.append(f"| {m['policyStore']} | {m['nativeQueryMs']:.2f} | {m['associationCheckMs']:.2f} | {m['allowlistedSizeEstimationMs']:.2f} | {json.dumps(m['canonicalStageMs'])} |")
        lines += ['', '## Matriz observada: ' + r['source']['file'], '',
                  '| Almacén | Fuente | Campo | Tipo CIM declarado | Tipos CLR observados | Presentes / null / ausentes | Destino |',
                  '|---|---|---|---|---|---|---|']
        for row in r['propertyMatrix']:
            info = row['observation'] or {}
            types = ', '.join(info.get('clrTypes', {})) or 'No observado'
            counts = f"{info.get('present', 0)} / {info.get('null', 0)} / {info.get('absent', 0)}"
            lines.append('| ' + ' | '.join([row['policyStore'], row['source'], row['legacyField'],
                         row['declaredCimType'] or 'No adjunto', types, counts, row['destination']]) + ' |')
        lines += ['', 'Hallazgos (requieren revisión y pruebas; no son normalizaciones implementadas):', '']
        for finding in r['findings']:
            lines.append('- ' + '/'.join([finding['policyStore'], finding['source'], finding['field']]) + ': ' + finding['code'])
    lines += ['', 'ANALYSIS.json contiene la celda OS/PS/NetSecurity, matriz de los 39 campos por almacén, tipos y metadatos adicionales, consultas y sus tiempos.',
              'Las muestras se revisan por separado: no se suman reglas como si fueran entidades distintas.',
              'PARTIAL/ITEM_LIMIT indica un límite de muestra; por sí solo no prueba omisión de filas ni un fallo de consultas. No se conoce el total del host.',
              'CIM StringArray frente a escalar CLR requiere comprobar el getter adaptado y su JSON antes de normalizar.',
              'Los hallazgos de null/ausencia/arrays/perfiles quedan pendientes; no se imputan valores.',
              'Las propiedades CIM extra incluyen heredadas y posibles alias. IDENTIFIED no significa controles nuevos ni cobertura normalizada.',
              'Sin Warm controlado ni n suficiente, no se calculan p95 ni garantías Standard/Deep.',
              'No hay evidencia de accesibilidad externa ni de cumplimiento. Los informes permanecen fuera del checkout.']
    (output / 'REPORT.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('PASS: saved native reports reviewed offline; analysis remains outside repository')


if __name__ == '__main__':
    main()
