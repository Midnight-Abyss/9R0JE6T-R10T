import hashlib, shutil, subprocess, tempfile, unittest
from pathlib import Path
from reverse_forge.analysis_orchestrator import AnalysisCommandRegistry, AnalysisState

class TestPhaseH(unittest.TestCase):
    def test_sysv_call_argument_and_return(self):
        rows=[{"va":"0x1000","mnem":"mov","ops":"rdi, rbx"},
              {"va":"0x1005","mnem":"call","ops":"target","is_call":True},
              {"va":"0x100a","mnem":"mov","ops":"r12, rax"}]
        r=AnalysisCommandRegistry._trace_cfg_register_dataflow([{"addr":"0x1000","successors":[]}],rows)
        self.assertTrue(any(x["register"]=="rdi" and x["use_mnemonic"]=="call" for x in r["chains"]))
        self.assertTrue(any(x["register"]=="rax" and x["definition_mnemonic"]=="call_return" and x["use_va"]=="0x100a" for x in r["chains"]))

    def test_win64_arguments(self):
        rows=[{"va":"0x2000","mnem":"mov","ops":"rcx, rbx"},{"va":"0x2005","mnem":"call","ops":"target","is_call":True}]
        r=AnalysisCommandRegistry._trace_cfg_register_dataflow([{"addr":"0x2000","successors":[]}],rows,abi="win64")
        self.assertIn("rcx",r["argument_registers"]); self.assertNotIn("rdi",r["argument_registers"])
        self.assertTrue(any(x["register"]=="rcx" and x["use_mnemonic"]=="call" for x in r["chains"]))

    def test_join_classification(self):
        b=[{"addr":"0x3000","successors":["0x3010","0x3020"]},{"addr":"0x3010","successors":["0x3030"]},{"addr":"0x3020","successors":["0x3030"]},{"addr":"0x3030","successors":[]}]
        ins=[{"va":"0x3010","mnem":"mov","ops":"rax, 1"},{"va":"0x3020","mnem":"mov","ops":"rax, 2"},{"va":"0x3030","mnem":"test","ops":"rax, rax"}]
        r=AnalysisCommandRegistry._trace_cfg_register_dataflow(b,ins)
        c=[x for x in r["chains"] if x["use_va"]=="0x3030" and x["register"]=="rax"]
        self.assertEqual(len(c),2); self.assertTrue(all(x["reachability"]=="ambiguous" and not x["must_reach"] for x in c))

    def test_common_definition_is_must(self):
        b=[{"addr":"0x4000","successors":["0x4010","0x4020"]},{"addr":"0x4010","successors":["0x4030"]},{"addr":"0x4020","successors":["0x4030"]},{"addr":"0x4030","successors":[]}]
        ins=[{"va":"0x4000","mnem":"mov","ops":"rax, 1"},{"va":"0x4030","mnem":"test","ops":"rax, rax"}]
        r=AnalysisCommandRegistry._trace_cfg_register_dataflow(b,ins)
        c=[x for x in r["chains"] if x["use_va"]=="0x4030" and x["register"]=="rax"]
        self.assertEqual(len(c),1); self.assertEqual(c[0]["reachability"],"must_reach")

    @unittest.skipUnless(shutil.which("gcc"),"gcc required")
    def test_real_compiled_elf_through_deep_analysis(self):
        src="\n".join([
            "__attribute__((noinline)) int sink(int x){return x+1;}",
            "__attribute__((noinline)) int source_fn(int x){volatile int slot=x; int y=sink(slot); return y+3;}",
            "int main(void){return source_fn(7);}"])
        with tempfile.TemporaryDirectory() as d:
            c=Path(d)/"fixture.c"; binary=Path(d)/"fixture"; c.write_text(src)
            subprocess.run(["gcc","-O0","-fno-pie","-no-pie","-fno-inline","-fno-omit-frame-pointer",str(c),"-o",str(binary)],check=True,capture_output=True)
            data=binary.read_bytes()
            from reverse_forge.whole_binary_function_indexer import WholeBinaryFunctionIndexer
            idx=WholeBinaryFunctionIndexer(data,{"architecture":"x86-64","entry_point":"0x401000"})
            target=next((f for f in idx.discover_all_functions() if f.name=="source_fn"),None)
            self.assertIsNotNone(target)
            st=AnalysisState(target_path=str(binary),sha256=hashlib.sha256(data).hexdigest(),size=len(data),
                format="ELF",architecture="x86-64",facts={"metadata":{"architecture":"x86-64","entry_point":hex(target.va)},
                "analysis_targets":[{"name":target.name,"va":target.va,"addr":hex(target.va)}],"abi":"sysv"})
            a=AnalysisCommandRegistry._deep_analyze_functions(st)["function_analyses"][0]
            self.assertNotEqual(a.get("status"),"FAILED",a.get("error"))
            self.assertGreater(a["instruction_count"],0); self.assertGreater(a["cfg_blocks"],0)
            self.assertTrue(a["cfg_register_dataflow"]["converged"])
            self.assertTrue(a["cfg_stack_dataflow"]["converged"])
            self.assertGreater(a["cfg_stack_dataflow"]["chain_count"], 0)
            self.assertTrue(any(x["register"]=="rdi" and x["use_mnemonic"]=="call" for x in a["cfg_register_dataflow"]["chains"]))

if __name__=="__main__": unittest.main()
