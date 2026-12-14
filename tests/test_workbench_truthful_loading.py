"""Regression tests for truthful GUI target loading and operation preconditions."""

from reverse_forge.gui_server import HTML_TEMPLATE


def _slice_between(source: str, start: str, end: str) -> str:
    start_at = source.index(start)
    end_at = source.index(end, start_at)
    return source[start_at:end_at]


def test_workbench_starts_without_fabricated_binary_state():
    state = _slice_between(HTML_TEMPLATE, "let appData = {", "\n};")
    assert 'format: "Unknown"' in state
    assert 'architecture: "Unknown"' in state
    assert "functions: []" in state
    assert "strings: []" in state
    assert "disassemblyLines: []" in state
    assert "0x4730" not in state
    assert "coreutils" not in state


def test_binary_load_failure_never_reports_a_mock_analysis_as_success():
    loader = _slice_between(
        HTML_TEMPLATE,
        "function loadBinaryFromServer(path)",
        "\nfunction renderAll()",
    )
    assert "LOAD FAILED:" in loader
    assert "PRELOADED_FUNCS.slice()" not in loader
    assert "applyFunctionBundleToUI(CLIENT_BUNDLES['0x4730'])" not in loader
    assert "INDEXED ${appData.functions.length} FUNCTIONS FROM ${path}" not in loader


def test_workbench_does_not_autoload_preloaded_demo_data():
    startup = _slice_between(
        HTML_TEMPLATE,
        "window.addEventListener('DOMContentLoaded'",
        "\n</script>",
    )
    assert "PRELOADED_FUNCS" not in startup
    assert "PRELOADED_BUNDLES" not in startup
    assert "No binary loaded" in startup


def test_analysis_actions_require_an_explicitly_loaded_target():
    assert "const path = appData.binaryPath || appData.currentBinaryPath || '/bin/ls';" not in HTML_TEMPLATE
    assert HTML_TEMPLATE.count("Load a binary before running this operation.") == 10


def test_failed_analysis_actions_do_not_emit_fabricated_results():
    for signature, next_signature in (
        ("async function runCPUEmulation()", "async function runForceExecVisor()"),
        ("async function runForceExecVisor()", "async function runVulnAudit()"),
        ("async function runVulnAudit()", "async function runYaraGenerator()"),
        ("async function runYaraGenerator()", "async function execNativeRustCmd(cmd)"),
        ("async function execNativeRustCmd(cmd)", "function runFullPipeline()"),
    ):
        action = _slice_between(HTML_TEMPLATE, signature, next_signature)
        assert "catch (error)" in action
        assert "FAILED:" in action
        assert "coreutils" not in action
        assert "verified intact" not in action.lower()
        assert "executed\"" not in action


def test_function_navigation_does_not_apply_embedded_demo_bundles():
    navigation = _slice_between(
        HTML_TEMPLATE,
        "function selectAndDecompileFunction(va, nameHint)",
        "\nfunction ",
    )
    assert "CLIENT_BUNDLES" not in navigation
    assert "synthesizeBundleFromBytes" not in navigation
    assert "fetchWorkbenchJson" in navigation
    assert "FUNCTION ANALYSIS FAILED:" in navigation


def test_patch_ui_requires_server_authorization_and_never_mutates_local_disassembly():
    patch_ui = _slice_between(HTML_TEMPLATE, "function openPatchModal()", "\nfunction ")
    assert "Authorization" in patch_ui
    assert "approval_grant" in patch_ui
    assert "fetchWorkbenchJson" in patch_ui
    assert "ins.mnem =" not in patch_ui
    assert "PATCH REJECTED:" in patch_ui
    assert "loadBinaryFromServer(result.patched_path || path)" in patch_ui


def test_inspector_does_not_invent_bytes_or_instructions():
    inspector = _slice_between(HTML_TEMPLATE, "function inspectByteOffset(offsetHex)", "\nfunction ")
    assert "41574c8d3d8f9801" not in inspector
    assert "'push r15'" not in inspector
    assert "No instruction at selected address" in inspector
