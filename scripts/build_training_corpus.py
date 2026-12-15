import argparse, hashlib, json, subprocess
from datetime import datetime, timezone
from pathlib import Path

def revision(root):
    try:
        return subprocess.check_output(["git","rev-parse","HEAD"],cwd=root,text=True,stderr=subprocess.DEVNULL).strip()
    except Exception:
        return None

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--apk",required=True,type=Path)
    p.add_argument("--source-id",default="authorized-apk-sample")
    p.add_argument("--license-status",default="metadata-only; raw artifact redistribution rights not asserted")
    p.add_argument("--out",type=Path,default=Path("training_data/seed/v0.1.jsonl"))
    p.add_argument("--max-members",type=int,default=128)
    a=p.parse_args()
    artifact=a.apk.resolve()
    if not artifact.is_file(): raise SystemExit("artifact not found")
    from reverse_forge.archive_container_triage_engine import ArchiveContainerTriageEngine
    if a.max_members < 1 or a.max_members > ArchiveContainerTriageEngine.MAX_ARCHIVE_ENTRIES:
        raise SystemExit("max-members must be between 1 and MAX_ARCHIVE_ENTRIES")
    ArchiveContainerTriageEngine.MAX_INSPECTED_MEMBERS = a.max_members
    raw=artifact.read_bytes()
    report=ArchiveContainerTriageEngine().triage_container(raw)
    meta=report.bundler_metadata
    digest=hashlib.sha256(raw).hexdigest()
    root=Path(__file__).resolve().parents[1]
    now=datetime.now(timezone.utc).isoformat()
    common={
      "schema_version":"1.0",
      "artifact":{"sha256":digest,"size_bytes":len(raw),"format":report.container_type,
        "architecture":None,"source_id":a.source_id,"raw_artifact_committed":False},
      "provenance":{"source_type":"authorized_local_cloud_lab_sample","source_url":None,
        "license_status":a.license_status,"tool":"Morrow ArchiveContainerTriageEngine",
        "tool_version":"repository-working-tree","builder_revision":revision(root),"collected_at":now},
      "split_group":"artifact-family:"+digest[:16]
    }
    records=[]
    def add(kind,suffix,analysis,limits):
        r=dict(common)
        r.update({"record_id":hashlib.sha256((digest+":"+kind+":"+suffix).encode()).hexdigest()[:24],
          "record_type":kind,"analysis":analysis,"evidence":[],
          "label":{"status":"unreviewed","value":None,
            "basis":"Tool-derived structural observations only; no security verdict.",
            "reviewer_or_oracle":None,"confidence":None,"scope":None},
          "limitations":limits})
        records.append(r)
    add("artifact_summary","container",{
      "container_type":report.container_type,"is_container":report.is_container,
      "total_members_inspected":report.total_members_inspected,
      "executable_payloads_count":report.executable_payloads_count,
      "zip_bomb_blocked":report.zip_bomb_blocked,"bundler_metadata":meta
    },["Static triage only; no runtime behaviour or exploitability established.",
       "Security API references are not vulnerabilities."])
    add("analysis_observation","archive-coverage",{
      "declared_entries":meta.get("archive_entries_declared"),
      "inspected_entries":meta.get("archive_entries_inspected"),
      "inspection_truncated":meta.get("inspection_truncated"),
      "analysis_complete":meta.get("analysis_complete"),
      "path_collision_count":meta.get("case_insensitive_path_collisions_count"),
      "unsafe_path_count":meta.get("unsafe_member_paths_count"),
      "archive_structure_errors":meta.get("archive_structure_errors")
    },["Path collision counts require path-level review.",
       "Truncated analysis cannot support a verified-negative label."])
    add("format_summary","dex",{
      "dex_files_count":meta.get("dex_files_count"),"dex_files_analyzed":meta.get("dex_files_analyzed"),
      "dex_files_valid":meta.get("dex_files_valid"),"defined_methods":meta.get("dex_defined_methods"),
      "code_items":meta.get("dex_code_items"),"decoded_instructions":meta.get("dex_decoded_instructions"),
      "basic_blocks":meta.get("dex_basic_blocks"),"cfg_edges":meta.get("dex_cfg_edges"),
      "switch_targets":meta.get("dex_switch_targets"),"exception_edges":meta.get("dex_exception_edges"),
      "invoke_references":meta.get("dex_invoke_references"),
      "register_definitions":meta.get("dex_register_definitions"),
      "register_uses":meta.get("dex_register_uses"),
      "resolved_register_uses":meta.get("dex_resolved_register_uses"),
      "register_flow_mode":meta.get("dex_register_flow_mode"),
      "security_api_reference_count":len(meta.get("dex_security_api_calls") or []),
      "security_api_reference_sample":(meta.get("dex_security_api_calls") or [])[:32]
    },["Register-flow metrics are lexical, not SSA or CFG-aware reaching definitions.",
       "API references do not establish reachability, invocation, or vulnerability."])
    add("analysis_observation","patching-boundary",{"patching":meta.get("android_patching")},
        ["Patching is disabled; this is readiness metadata, not a patch attempt."])
    a.out.parent.mkdir(parents=True,exist_ok=True)
    a.out.write_text("".join(json.dumps(r,sort_keys=True,ensure_ascii=False)+"\n" for r in records),encoding="utf-8")
    manifest={"dataset_version":"0.1","schema":"training_data/schema.json","record_count":len(records),
      "artifact_count":1,"artifact_sha256":digest,"artifact_size_bytes":len(raw),
      "source_id":a.source_id,"license_status":a.license_status,"raw_artifact_committed":False,
      "records_file":str(a.out),"max_members":a.max_members,"generated_at":now,"builder_revision":revision(root),
      "security_labels":"none; all records are unreviewed structural observations",
      "coverage":{"archive_entries_declared":meta.get("archive_entries_declared"),
        "archive_entries_inspected":meta.get("archive_entries_inspected"),
        "inspection_truncated":meta.get("inspection_truncated"),
        "analysis_complete":meta.get("analysis_complete")}}
    (a.out.parent/"manifest.json").write_text(json.dumps(manifest,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print(json.dumps({"records":len(records),"sha256":digest,"output":str(a.out),
      "analysis_complete":meta.get("analysis_complete"),
      "inspection_truncated":meta.get("inspection_truncated")},indent=2))
if __name__=="__main__": main()
