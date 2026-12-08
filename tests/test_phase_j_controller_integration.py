import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from reverse_forge.investigation_controller import UnifiedInvestigationController


@unittest.skipUnless(shutil.which("gcc") and shutil.which("objdump"), "GCC and objdump required")
class TestPhaseJControllerRealBinary(unittest.TestCase):
    def test_full_controller_runs_binary_and_g_e_f_pipeline(self):
        source = """#include <stdlib.h>
__attribute__((noinline)) int vulnerable(void) {
    char *p = getenv("RF_PHASE_J_COMMAND");
    __asm__ volatile("" : "+r"(p));
    return system(p) + 1;
}
int main(void) { return vulnerable(); }
"""
        with tempfile.TemporaryDirectory(prefix="rf-phase-j-") as temp:
            c_file = Path(temp) / "phase_j.c"
            binary = Path(temp) / "phase_j"
            report_file = Path(temp) / "phase_j-report.json"
            c_file.write_text(source)
            subprocess.run(
                ["gcc", "-O2", "-fno-pie", "-no-pie", "-fno-builtin",
                 "-fno-omit-frame-pointer", str(c_file), "-o", str(binary)],
                check=True, capture_output=True, text=True,
            )
            report = UnifiedInvestigationController().run(
                intent="Perform static vulnerability research on this binary",
                target=str(binary),
                output=str(report_file),
                max_steps=100,
                max_seconds=120,
                allowed_roots=[temp],
                tenant_id="phase-j-test",
            )
            unified = report["unified_investigation"]
            self.assertEqual(unified["session"]["status"], "COMPLETED")
            self.assertTrue(report["security"]["target_integrity_verified"])
            self.assertTrue(report["security"]["dynamic_actions_blocked"])
            self.assertFalse(report["intent"]["dynamic_executed"])
            self.assertIn("phase_g", unified["pipeline"])
            self.assertIn("phase_e", unified["pipeline"])
            self.assertIn("phase_f", unified["pipeline"])
            self.assertEqual(unified["pipeline"]["phase_f"]["validation"]["issue_count"], 0)
            facts = report["execution"]["facts"]
            self.assertIn("vulnerability_intelligence", facts)
            self.assertGreaterEqual(
                facts["vulnerability_intelligence"]["summary"]["semantic_path_count"], 1
            )
            self.assertGreaterEqual(unified["pipeline"]["summary"]["phase_g_hypotheses"], 1)
            self.assertTrue(report_file.is_file())


if __name__ == "__main__":
    unittest.main()
