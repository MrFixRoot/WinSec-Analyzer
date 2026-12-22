import json
import fnmatch
import posixpath
import re
import shutil
import subprocess
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]


def is_private_path(path):
    path = path.replace('\\', '/').lower()
    # The directory marker ships no local baseline rules.
    if path == 'config/baselines/local/.gitkeep':
        return False
    name = path.rsplit('/', 1)[-1]
    return (
        name in {'agents.md', 'contributing.md', 'claude.md', 'gemini.md',
                 'copilot-instructions.md', '.env'}
        or fnmatch.fnmatchcase(name, '*.agent.md')
        or fnmatch.fnmatchcase(name, '*.instructions.md')
        or fnmatch.fnmatchcase(name, '.env.*')
        or path.startswith(('docs/', '.github/agents/', '.github/instructions/',
                            '.claude/', '.codex/', '.cursor/', 'device/', 'devices/',
                            'scans/', 'snapshots/', 'evidence/', 'reports/', 'logs/',
                            'output/', 'tmp/', 'temp/', 'artifacts/', 'config/private/',
                            'config/local/', 'config/baselines/local/', 'config/benchmarks/local/'))
    )


class RepoStructureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = json.loads((ROOT / 'catalog/collectors.json').read_text(encoding='utf8'))

    def test_32_collectors_6_domains(self):
        agents = self.catalog['collectors']
        self.assertEqual(len(agents), 32)
        self.assertEqual(len({a['id'] for a in agents}), len(agents))
        self.assertEqual({a['domain'] for a in agents}, {
            'SystemSecurity', 'NetworkSecurity', 'IdentityAccess',
            'ServicesHardening', 'LoggingAuditing', 'PatchManagement',
        })

    def test_registered_agent_implementations(self):
        for a in self.catalog['collectors']:
            with self.subTest(collector=a['id']):
                p = ROOT / 'src/collectors' / a['domain'] / f"{a['id']}.ps1"
                self.assertTrue(p.is_file())
                source = p.read_text(encoding='utf8')
                self.assertIn(f"function {a['function']} ", source)
                self.assertIn('New-WinSecPayload', source)
                self.assertIn('[switch]$Deep', source)
                self.assertFalse(re.search(r'\b(?:Set|Enable|Disable|Remove)-(?:NetFirewall|MpPreference|BitLocker|Service|LocalUser|Smb|ItemProperty)', source))

    def test_inventory_matches_catalog(self):
        inv = json.loads((ROOT / 'catalog/evidence-inventory.json').read_text(encoding='utf8'))
        self.assertEqual(inv['itemCount'], len(inv['items']))
        agents = {a['id'] for a in self.catalog['collectors']}
        self.assertTrue(all(i['collector'] in agents for i in inv['items']))
        self.assertTrue(all(i['winsecRuleStatus'] == 'AWAITING_BASELINE_DEFINITION' for i in inv['items']))

    def test_rules_and_mappings_only_nist_winsec(self):
        nist = json.loads((ROOT / 'config/mappings/nist-csf-2.0.json').read_text(encoding='utf8'))
        corr = json.loads((ROOT / 'config/correlation-rules/cross-domain.json').read_text(encoding='utf8'))
        example = json.loads((ROOT / 'config/baselines/WinSec/example-NOT-ACTIVE.json').read_text(encoding='utf8'))
        self.assertEqual(nist['schemaVersion'], '1')
        self.assertEqual(nist['framework'], 'NIST CSF 2.0')
        self.assertEqual(nist['source'], 'https://csrc.nist.gov/pubs/cswp/29/the-nist-cybersecurity-framework-csf-20/final')
        self.assertEqual(example['framework'], 'WinSec Baseline')
        self.assertEqual(example['baseline']['targetOS'], 'Windows11')
        self.assertEqual(len(corr['correlations']), 4)
        self.assertFalse(example['verified'])
        self.assertFalse(example['rules'])
        ids={a['id'] for a in self.catalog['collectors']}
        for rule in corr['correlations']:
            self.assertTrue(set(rule['required']).issubset(ids))
            self.assertTrue(all(f['collector'] in ids for f in rule['facts']))
        appendix_a_references = {
            'PR.PS': {'PR.PS-01', 'PR.PS-02'},
            'PR.DS': {'PR.DS-01'},
            'PR.AA': {'PR.AA-01', 'PR.AA-05'},
            'DE.CM': {'DE.CM-09'},
            'ID.AM': {'ID.AM-02'},
            'ID.RA': set(),  # Context for risk assessment without a subcategory claim.
        }
        self.assertCountEqual([entry['category'] for entry in nist['mappings']], appendix_a_references)
        self.assertEqual({collector for entry in nist['mappings'] for collector in entry['collectors']}, ids)
        for entry in nist['mappings']:
            with self.subTest(category=entry['category']):
                self.assertTrue(entry['collectors'])
                self.assertTrue(set(entry['collectors']).issubset(ids))
                self.assertTrue(entry['note'].strip())
                references = set(re.findall(r'\b[A-Z]{2}\.[A-Z]{2}-\d{2}\b', entry['note']))
                self.assertEqual(references, appendix_a_references[entry['category']])

    def test_shipped_baseline_scope_and_sources(self):
        path = ROOT / 'config/baselines/WinSec/windows11-pro.json'
        pack = json.loads(path.read_text(encoding='utf8'))
        self.assertTrue(pack['verified'])
        self.assertEqual(pack['schemaVersion'], '1')
        self.assertEqual(pack['framework'], 'WinSec Baseline')
        self.assertEqual(pack['baseline']['targetOS'], 'Windows11')
        self.assertEqual(pack['baseline']['edition'], 'Professional')
        self.assertEqual(pack['productType'], 1)
        rule_ids = [rule['id'] for rule in pack['rules']]
        self.assertEqual(len(rule_ids), len(set(rule_ids)))
        self.assertTrue({'WSB-UAC-001', 'WSB-SMB-001'}.issubset(rule_ids))
        collectors = {entry['id'] for entry in self.catalog['collectors']}
        for rule in pack['rules']:
            with self.subTest(rule=rule['id']):
                self.assertTrue(rule['verified'])
                self.assertIn(rule['collector'], collectors)
                self.assertTrue(rule['source'].startswith('https://learn.microsoft.com/'))
                self.assertIn(rule['severity'], {'LOW', 'MEDIUM', 'HIGH'})
                self.assertTrue(rule['rationale'].strip())
                self.assertIn(rule['expected'], rule['allowedValues'])
        coverage = json.loads((ROOT / 'config/mappings/analysis-controls.json').read_text(encoding='utf8'))
        self.assertCountEqual([control['id'] for control in coverage['controls']], collectors)
        outcomes = {entry['id'] for entry in coverage['outcomes']}
        for control in coverage['controls']:
            with self.subTest(control=control['id']):
                self.assertTrue(control['review'].strip())
                self.assertTrue(control['observations'])
                self.assertTrue(control['nist'])
                self.assertTrue(set(control['nist']).issubset(outcomes))
                self.assertTrue(control['source'].startswith('https://learn.microsoft.com/'))

    def test_private_path_classification(self):
        private_paths = (
            'AGENTS.md', 'src/collectors/SystemSecurity/AGENTS.md', 'CONTRIBUTING.md',
            'docs/architecture.md', '.github/agents/test.md', 'device/inventory.json',
            'devices/manifest.json', 'scans/private.scan.json', 'snapshots/manifest.json',
            'evidence/probe.json', 'reports/report.json', 'logs/session.log',
            'output/report.html', 'tmp/probe.json', 'temp/probe.json', 'artifacts/probe.zip',
            '.env.local', 'config/private/test.json', 'config/local/test.json',
            'config/baselines/local/personal.json',
        )
        for path in private_paths:
            with self.subTest(path=path):
                self.assertTrue(is_private_path(path))
        self.assertFalse(is_private_path('config/baselines/local/.gitkeep'))

    def test_public_help_maps(self):
        domains = sorted({entry['domain'] for entry in self.catalog['collectors']})
        paths = ['help/README.md'] + [f'help/{domain}.md' for domain in domains]
        for path in paths:
            with self.subTest(path=path):
                self.assertFalse(is_private_path(path))
                text = (ROOT / path).read_text(encoding='utf8')
                self.assertTrue(text.startswith('# Ayuda / '))
                self.assertTrue(text.splitlines()[2].strip())
        if (ROOT / '.git').exists() and shutil.which('git'):
            subprocess.run(['git', 'ls-files', '--error-unmatch', '--', *paths],
                           cwd=ROOT, capture_output=True, check=True)

    def test_tracked_files_exclude_private_content(self):
        if not (ROOT / '.git').exists() or not shutil.which('git'):
            self.skipTest('Git index is unavailable in a source archive')
        result = subprocess.run(['git', 'ls-files', '-z'], cwd=ROOT,
                                capture_output=True, check=True)
        files = result.stdout.decode('utf8').split('\0')
        for config in ('.gitignore', '.gitattributes'):
            self.assertNotIn(config, files, 'Checkout-specific Git configuration must stay local')
        private = [path for path in files if path and is_private_path(path)]
        self.assertEqual(private, [], 'Private paths are still tracked by Git')
        marker = ROOT / 'config/baselines/local/.gitkeep'
        if marker.exists():
            self.assertIn(marker.read_text(encoding='utf8').strip(),
                          ('', '# Local WinSec Baseline rule packs are intentionally ignored.'),
                          'The local-pack marker must contain no rule pack or private data')

    def test_public_readme_links(self):
        text = (ROOT / 'README.md').read_text(encoding='utf8')
        for target in re.findall(r'\[[^\]]*\]\(([^)]+)\)', text):
            parts = urlsplit(target.strip('<>'))
            if parts.scheme or parts.netloc or not parts.path:
                continue
            path = posixpath.normpath(unquote(parts.path))
            with self.subTest(link=target):
                self.assertFalse(is_private_path(path), 'README links to private documentation')
                self.assertTrue((ROOT / path).is_file(), 'README link target is missing')

    def test_windows_11_and_no_app_version_in_banner(self):
        common=(ROOT/'src/core/Common.ps1').read_text(encoding='utf8')
        banner=(ROOT/'src/ui/Console.ps1').read_text(encoding='utf8')
        self.assertIn('ProductType',common)
        self.assertIn('22000',common)
        self.assertIn('mrRoot',banner)
        self.assertNotIn('$Version',banner)


if __name__ == '__main__':
    unittest.main()
