"""Supervise offline PowerShell benchmarks; only synthetic records, no Windows queries."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--core', type=Path)
    parser.add_argument('--label', default='current')
    parser.add_argument('--counts', default='0,1,10,100,500,1000')
    parser.add_argument('--iterations', type=int, default=3)
    parser.add_argument('--timeout', type=float, default=60)
    parser.add_argument('--runtime', choices=['both', 'ps51', 'ps7'], default='both')
    parser.add_argument('--count-calls', action='store_true')
    args = parser.parse_args()
    if args.timeout <= 0 or not 1 <= args.iterations <= 30:
        parser.error('Positive timeout and 1..30 iterations required')
    counts = [int(x) for x in args.counts.split(',')]
    if any(not 0 <= x <= 1000 for x in counts):
        parser.error('Synthetic sizes must be in 0..1000')
    root = Path(__file__).resolve().parents[1]
    args.output.mkdir(parents=True, exist_ok=True)
    environment = {k: v for k, v in os.environ.items() if k.upper() != 'PSMODULEPATH'}
    jobs = []
    for runtime, executable in [('ps51', 'powershell.exe'), ('ps7', 'pwsh')]:
        if args.runtime not in ('both', runtime):
            continue
        host = shutil.which(executable)
        if not host:
            jobs.append({'runtime': runtime, 'status': 'UNAVAILABLE'})
            continue
        for count in counts:
            report = args.output / f'{args.label}-{runtime}-{count}.json'
            command = [host, '-NoProfile', '-NonInteractive', '-File',
                       str(root / 'tools/Measure-WinSecEvidencePipeline.ps1'),
                       '-PackageRoot', str(args.package.resolve()), '-Report', str(report.resolve()),
                       '-Label', args.label, '-Rules', str(count), '-Iterations', str(args.iterations)]
            if args.core:
                command.extend(['-CoreRoot', str(args.core.resolve())])
            if args.count_calls:
                command.append('-CountCalls')
            start = time.perf_counter()
            job = {'runtime': runtime, 'rules': count, 'report': report.name,
                   'timeoutSeconds': args.timeout, 'command': command}
            # Temporary evidence belongs to this subprocess only. The parent knows its
            # isolated directory so timeout cleanup never searches unrelated files.
            import tempfile
            with tempfile.TemporaryDirectory(prefix='winsec-pipeline-case-') as temporary:
                child_env = dict(environment, TEMP=temporary, TMP=temporary)
                try:
                    result = subprocess.run(command, cwd=root, env=child_env, capture_output=True,
                                            timeout=args.timeout)
                    job.update(status='COMPLETED' if result.returncode == 0 else 'FAILED',
                               exitCode=result.returncode,
                               output=(result.stdout + result.stderr).decode(errors='replace')[-4000:])
                except subprocess.TimeoutExpired:
                    job['status'] = 'INTERRUPTED_TIME_LIMIT'
            job['wallMs'] = (time.perf_counter() - start) * 1000
            jobs.append(job)
            if report.exists():
                checkpoint = json.loads(report.read_text(encoding='utf-8-sig'))
                if job['status'] in ('INTERRUPTED_TIME_LIMIT', 'FAILED'):
                    checkpoint['status'] = job['status']
                    checkpoint['interruptedStage'] = checkpoint['currentStage']
                    checkpoint['exitCode'] = job.get('exitCode')
                    report.write_text(json.dumps(checkpoint, indent=2) + '\n', encoding='utf-8')
            (args.output / f'{args.label}-supervisor.json').write_text(
                json.dumps({'nativeQueriesPerformed': False, 'jobs': jobs}, indent=2) + '\n', encoding='utf-8')
            print(f"{args.label} {runtime} {count}: {job['status']} ({job['wallMs']/1000:.1f}s)", flush=True)
    return int(any(x['status'] == 'FAILED' for x in jobs))


if __name__ == '__main__':
    raise SystemExit(main())
