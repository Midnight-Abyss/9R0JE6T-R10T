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
            statuses = report.get("capability_status", [])
            identify = next(item for item in statuses if item["capability_id"] == "identify_binary")
            self.assertEqual(identify["status"], "available")
            self.assertTrue(any(item["status"] == "implemented_but_unwired" for item in statuses))
            self.assertFalse(any(item["execution_status"] == "COMPLETED" and
                                 item["availability"] == "implemented_but_unwired"
                                 for item in statuses))

    def test_partial_investigation_resumes_from_last_command_boundary(self):
        source = "int helper(int x) { return x * 7 + 3; } int main(void) { return helper(4); }"
        with tempfile.TemporaryDirectory(prefix="morrow-resume-") as temp:
            c_file = Path(temp) / "resume.c"
            binary = Path(temp) / "resume"
            first_report = Path(temp) / "first.json"
            second_report = Path(temp) / "resumed.json"
            c_file.write_text(source)
            subprocess.run(["gcc", "-O0", "-g", str(c_file), "-o", str(binary)],
                           check=True, capture_output=True, text=True)
            controller = UnifiedInvestigationController()
            first = controller.run(
                intent="Perform static binary reconnaissance and function analysis",
                target=str(binary), output=str(first_report), max_steps=1,
                max_seconds=30, allowed_roots=[temp])
            unified = first["unified_investigation"]
            self.assertEqual(unified["session"]["status"], "PARTIAL")
            session_id = unified["session"]["session_id"]
            controller_after_restart = UnifiedInvestigationController()
            stored = controller_after_restart.load_session(session_id)
            self.assertTrue(stored["event_chain"]["valid"])
            self.assertIsNotNone(stored["session"]["runtime_checkpoint"])
            event_rows = controller.session_store.get_unresolved_command_intents(session_id)
            self.assertEqual(event_rows, [])
            chain_rows = controller.session_store.verify_chain(session_id)
            self.assertTrue(chain_rows["valid"])
            resumed = controller_after_restart.resume(
                session_id, intent="Perform static binary reconnaissance and function analysis",
                target=str(binary), output=str(second_report), max_steps=100,
                max_seconds=120, allowed_roots=[temp])
            self.assertEqual(resumed["unified_investigation"]["session"]["session_id"], session_id)
            self.assertEqual(resumed["unified_investigation"]["session"]["status"], "COMPLETED")
            completed = resumed["planning"]["completed_commands"]
            self.assertIn("identify_binary", completed)
            self.assertIn("build_dossier", completed)
            self.assertTrue(resumed["security"]["target_integrity_verified"])


if __name__ == "__main__":
    unittest.main()
