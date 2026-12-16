"""Summarize supervised synthetic measurements without extrapolating missing samples."""
import argparse
import json
import math
from pathlib import Path
import statistics


COMPONENTS = ['indexBuildMs', 'structuralMs', 'semanticMs', 'relationshipMs',
              'projectionMs', 'serializationMs', 'diskWriteMs', 'diskReadParseMs', 'pipelineMs']


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def summarize(report):
    warm = [x for x in report['measurements'] if x['kind'] == 'WARM']
    cold = [x for x in report['measurements'] if x['kind'] == 'COLD']
    result = {'status': report['status'], 'coldSamples': len(cold), 'warmSamples': len(warm),
              'cold': {k: cold[0][k] for k in COMPONENTS} if cold else None,
              'warm': None, 'moduleLoadMs': report['moduleLoadMs'],
              'coreDefinitionLoadMs': report['coreDefinitionLoadMs'],
              'packageLoadMs': report.get('packageLoadMs'),
              'interruptedStage': report.get('interruptedStage')}
    if warm:
        values = sorted(x['pipelineMs'] for x in warm)
        result['warm'] = {k: statistics.median(x[k] for x in warm) for k in COMPONENTS}
        result['warm'].update(minMs=values[0], maxMs=values[-1],
                              standardDeviationMs=statistics.stdev(values) if len(values) > 1 else None,
                              p95Ms=values[math.ceil(.95 * len(values)) - 1] if len(values) >= 20 else None)
    samples = report['measurements']
    result['jsonBytes'] = samples[0]['jsonBytes'] if samples else None
    result['sampledPeakProcessMiB'] = max((x['sampledPeakWorkingSetBytes'] for x in samples), default=0) / 2**20 if samples else None
    result['canonicalHashes'] = sorted({x['canonicalSha256'] for x in samples})
    result['legacyHashes'] = sorted({x['legacySha256'] for x in samples})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    args = parser.parse_args()
    root = args.root
    matrix = []
    for runtime in ['ps51', 'ps7']:
        for count in [0, 1, 10, 100, 500, 1000]:
            row = {'runtime': runtime, 'rules': count, 'variants': {}}
            for folder, label in [('baseline', 'before'), ('lookup-measurements', 'lookup'),
                                  ('optimized-candidate', 'optimized'), ('final', 'final')]:
                file = root / folder / f'{label}-{runtime}-{count}.json'
                if label == 'final':
                    file = root / 'safe' / f'safe-{runtime}-{count}.json'
                    if count <= 10:
                        file = root / 'safe-small' / f'safe-small-{runtime}-{count}.json'
                if file.exists():
                    row['variants'][label] = summarize(read(file))
            measured = [x for x in row['variants'].values() if x['canonicalHashes']]
            row['canonicalEquivalent'] = len({tuple(x['canonicalHashes']) for x in measured}) <= 1
            row['legacyEquivalent'] = len({tuple(x['legacyHashes']) for x in measured}) <= 1
            if not row['canonicalEquivalent'] or not row['legacyEquivalent']:
                raise ValueError(f'Output difference in {runtime}/{count}')
            matrix.append(row)
    result = {'kind': 'SYNTHETIC_PIPELINE_SCALABILITY', 'nativeQueriesPerformed': False,
              'p95Method': 'Nearest rank, only when at least 20 WARM samples exist; otherwise null.',
              'relationshipTiming': 'Subset of semanticMs, never added twice.',
              'totalTiming': 'pipelineMs includes checksum and reporting checkpoints; module/package/preparation outside the per-document total are reported separately.',
              'rows': matrix}
    (root / 'SCALABILITY.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    lines = ['# Escalabilidad sintética medida', '',
             'Milisegundos. Fría = primera operación en proceso nuevo; caliente excluye fría y calentamiento. ',
             'p95 de rango más próximo solo con n≥20 calientes. — significa no medido o muestras insuficientes.', '',
             '| Runtime | Reglas | Antes fría | Antes mediana caliente | Después fría | Después mediana caliente | n caliente | p95 después | JSON bytes | Working set mayor MiB |',
             '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|']
    def ms(value):
        return '—' if value is None else f'{value:.1f}'
    for row in matrix:
        before = row['variants'].get('before', {})
        after = row['variants'].get('final', {})
        def stage(data, kind, key='pipelineMs'):
            return (data.get(kind) or {}).get(key)
        lines.append('| ' + ' | '.join([row['runtime'], str(row['rules']),
                     ms(stage(before, 'cold')), ms(stage(before, 'warm')),
                     ms(stage(after, 'cold')), ms(stage(after, 'warm')),
                     str(after.get('warmSamples', 0)), ms(stage(after, 'warm', 'p95Ms')),
                     str(after.get('jsonBytes', '—')), ms(after.get('sampledPeakProcessMiB'))]) + ' |')
    lines += ['', 'Los procesos interrumpidos conservan solo iteraciones completas y la etapa interrumpida. ',
              'SCALABILITY.json incluye estado, mínimos/máximos/desviación y todas las fases; no extrapolar los huecos.',
              'Memoria es working set del proceso muestreado, no un pico continuo ni una asignación exclusiva.',
              'El benchmark añade validación de manifest, hash y archivo temporal respecto al benchmark de la fase anterior.',
              'Los hashes canónicos y de vistas legadas coinciden entre variantes de cada runtime/tamaño que tienen resultados completos.']
    (root / 'SCALABILITY.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print('PASS: scalability summary and equivalent output hashes')


if __name__ == '__main__':
    main()
