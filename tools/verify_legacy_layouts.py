"""Compare explicit legacy destinations to the three existing collector allowlists."""
import argparse
import json
import re
from pathlib import Path


def fields(text):
    return re.findall(r"'([^']+)'", text)


def inspect(root, package):
    layouts = json.loads((package / 'legacy-layouts.json').read_text(encoding='utf-8'))
    counts = {}
    for cid in ('WindowsFirewall', 'WindowsDefender', 'LocalUsers'):
        domain = 'IdentityAccess' if cid == 'LocalUsers' else 'SystemSecurity'
        text = (root / 'src/collectors' / domain / (cid + '.ps1')).read_text(encoding='utf-8-sig')
        expected = {}
        if cid == 'WindowsFirewall':
            arrays = re.findall(r'Select-WinSecProperties \$_ @\(([^)]+)\)', text)
            if len(arrays) != 2:
                raise ValueError('Firewall source form changed: review the extractor')
            expected.update(profiles=fields(arrays[0]), rules=fields(arrays[1]))
            for key, native in re.findall(r"Key='([^']+)'; Cmd='[^']+'; Fields=@\(([^)]+)\)", text):
                expected[key] = fields(native)
        elif cid == 'WindowsDefender':
            for name, variable in [('computerStatus', 'mp'), ('preferences', 'pref')]:
                match = re.search(r'Select-WinSecProperties \$' + variable + r' @\(([^)]+)\)', text)
                if not match:
                    raise ValueError('Defender source form changed: review the extractor')
                expected[name] = fields(match[1])
        else:
            match = re.search(r'Select-WinSecProperties \$_ @\(([^)]+)\)', text)
            if not match:
                raise ValueError('LocalUsers source form changed: review the extractor')
            expected['users'] = fields(match[1])
        groups = {g['target']: g for g in layouts[cid]['groups']}
        if set(groups) != set(expected):
            raise ValueError('Legacy dataset destination mismatch: ' + cid)
        for target, native in expected.items():
            if set(groups[target]['fields']) != set(native):
                raise ValueError('Missing/extra legacy destination: ' + cid + '/' + target)
            if any(v['kind'] not in ('PROPERTY', 'ASR_ARRAY', 'REMAINDER', 'BINDING_KEY') for v in groups[target]['fields'].values()):
                raise ValueError('Unknown legacy destination kind')
        counts[cid] = sum(len(v) for v in expected.values())
    return {'valid': True, 'legacyFieldsWithExplicitDestination': counts,
            'note': 'A destination is not proof of provider types or lossless real-data projection.'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--package', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(inspect(args.root, args.package), sort_keys=True))
