from pathlib import Path
import importlib.util, json
SCRIPT=Path(__file__).resolve().parents[1]/"scripts"/"validate_capability_catalog.py"
SPEC=importlib.util.spec_from_file_location("validate_capability_catalog",SCRIPT)
MODULE=importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(MODULE)
def test_catalog_is_valid():
    assert MODULE.validate()==[]
def test_duplicate_ids_rejected(tmp_path):
    data=json.loads(MODULE.CATALOG.read_text())
    data["capabilities"].append(data["capabilities"][0].copy())
    p=tmp_path/"catalog.json"; p.write_text(json.dumps(data))
    assert any("duplicate id" in e for e in MODULE.validate(p))
def test_existing_partial_requires_evidence(tmp_path):
    data=json.loads(MODULE.CATALOG.read_text())
    data["capabilities"][0].pop("evidence",None)
    p=tmp_path/"catalog.json"; p.write_text(json.dumps(data))
    assert any("requires evidence" in e for e in MODULE.validate(p))

