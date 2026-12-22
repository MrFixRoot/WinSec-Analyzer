import os
import shutil
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
POWERSHELL = shutil.which("powershell.exe") if os.name == "nt" else None


class UiSessionTests(unittest.TestCase):
    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_analysis_and_export_against_device_deletion(self):
        self._check_powershell_script("DerivedActivity.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_session_close_against_device_deletion(self):
        self._check_powershell_script("SessionCloseConcurrency.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_device_activity_against_scan_and_deletion(self):
        self._check_powershell_script("DeviceActivity.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_firewall_adapter_full_reader_integration(self):
        self._check_powershell_script("FirewallReaderIntegration.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_firewall_record_adapter_without_native_queries(self):
        self._check_powershell_script("FirewallRecordAdapter.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_shared_property_reads_with_synthetic_sources(self):
        self._check_powershell_script("PropertyReads.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_network_security_collectors_with_synthetic_sources(self):
        self._check_powershell_script("NetworkSecurity.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_identity_access_collectors_with_synthetic_sources(self):
        self._check_powershell_script("IdentityAccess.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_services_hardening_collectors_with_synthetic_sources(self):
        self._check_powershell_script("ServicesHardening.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_logging_auditing_collectors_with_synthetic_sources(self):
        self._check_powershell_script("LoggingAuditing.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_patch_management_collectors_with_synthetic_sources(self):
        self._check_powershell_script("PatchManagement.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_concurrent_synthetic_device_inventory(self):
        self._check_powershell_script("DeviceConcurrency.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_local_storage_atomicity(self):
        self._check_powershell_script("StorageAtomic.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_synthetic_collection_boundary_for_all_registered_collectors(self):
        self._check_powershell_script("CollectionBoundary.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_saved_snapshot_reporting(self):
        self._check_powershell_script("Reporting.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_framework_markdown_for_all_controls(self):
        self._check_powershell_script("AnalysisMarkdown.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_registry_review_and_projection_plan(self):
        self._check_powershell_script("RegistryReview.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_registry_pilot_contracts_and_simulations(self):
        self._check_powershell_script("RegistryPilot.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_offline_collection_preparation(self):
        self._check_powershell_script("CollectionPreparation.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_evidence_v3_readers(self):
        self._check_powershell_script("EvidenceV3.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_representation_proposal(self):
        self._check_powershell_script("RepresentationProposal.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_firewall_fidelity(self):
        self._check_powershell_script("FirewallFidelity.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_evidence_performance_safety(self):
        self._check_powershell_script("EvidencePerformance.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_firewall_pilot_simulations(self):
        self._check_powershell_script("FirewallPilot.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_technical_contract_semantics(self):
        self._check_powershell_script("EvidenceContracts.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_offline_evidence_readers(self):
        self._check_powershell_script("EvidenceReaders.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_canonical_snapshot_analysis_with_exact_packages(self):
        self._check_powershell_script("CanonicalSnapshotAnalysis.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_administrative_execution(self):
        self._check_powershell_script("Elevation.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_synthetic_ui_and_session_regressions(self):
        self._check_powershell_script("UiSession.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_synthetic_device_inventory_regressions(self):
        self._check_powershell_script("Devices.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_interactive_completion(self):
        self._check_powershell_script("Completion.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_analysis_recovery(self):
        self._check_powershell_script("AnalysisRecovery.Tests.ps1")

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_os_context_and_warning_status(self):
        self._check_powershell_script("OSContext.Tests.ps1")

    def _check_powershell_script(self, name):
        # A Python child of pwsh otherwise inherits PowerShell 7 module paths.
        environment = {key: value for key, value in os.environ.items()
                       if key.upper() != "PSMODULEPATH"}
        result = subprocess.run(
            [POWERSHELL, "-NoProfile", "-NonInteractive", "-File",
             str(ROOT / "tests" / name)],
            cwd=ROOT, env=environment, capture_output=True, timeout=90,
        )
        output = (result.stdout + result.stderr).decode(errors="replace")
        self.assertEqual(result.returncode, 0, output)
        self.assertIn("PASS:", output)

    @unittest.skipUnless(POWERSHELL, "Windows PowerShell 5.1 is required")
    def test_context_help_covers_each_registered_control(self):
        self._check_powershell_script("Help.Tests.ps1")
