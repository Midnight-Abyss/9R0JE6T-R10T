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
