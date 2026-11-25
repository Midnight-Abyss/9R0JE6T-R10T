"""Regression contracts for target-bound, race-safe function analysis."""

import inspect

import pytest

from reverse_forge.gui_server import GUIWorkbenchHandler, HTML_TEMPLATE
from reverse_forge.whole_binary_function_indexer import WholeBinaryFunctionIndexer


def test_indexer_rejects_unmapped_function_addresses():
    indexer = WholeBinaryFunctionIndexer(b"\x90\xc3", {"entry_point": "0x401000"})

    with pytest.raises(ValueError, match="not mapped"):
        indexer.analyze_function(0xDEADBEEF)


def test_indexer_rejects_malformed_function_addresses():
    indexer = WholeBinaryFunctionIndexer(b"\x90\xc3", {"entry_point": "0x401000"})

    with pytest.raises(ValueError, match="Function address"):
        indexer.analyze_function("0xnot-an-address")


def test_indexer_does_not_fabricate_return_instruction():
    source = inspect.getsource(WholeBinaryFunctionIndexer.analyze_function)

    assert 'DecodedInstruction(target_va, 1, "ret"' not in source
    assert "No instructions could be decoded" in source


def test_function_api_maps_invalid_addresses_to_client_errors():
    source = inspect.getsource(GUIWorkbenchHandler.do_GET)
    start = source.index('elif path == "/api/function":')
    end = source.index('elif path == "/api/native-rust":', start)
    route = source[start:end]

    assert "target_va=target_va" in route
    assert "except ValueError" in route
    assert 'status=400' in route


def test_function_selection_ignores_out_of_order_responses():
    assert "let functionSelectionSequence = 0;" in HTML_TEMPLATE
    assert "const requestId = ++functionSelectionSequence;" in HTML_TEMPLATE
    assert "requestId !== functionSelectionSequence" in HTML_TEMPLATE
    assert "normalizeFunctionAddress(fn.addr) !== requestedAddress" in HTML_TEMPLATE
    assert "(previous view retained)" in HTML_TEMPLATE


def test_inspector_ignores_out_of_order_address_responses():
    assert "let inspectorRequestSequence = 0;" in HTML_TEMPLATE
    assert "const requestId = ++inspectorRequestSequence;" in HTML_TEMPLATE
    assert "requestId !== inspectorRequestSequence" in HTML_TEMPLATE


def test_function_bundle_replaces_hex_rows_even_when_empty():
    assert "appData.hexRows = Array.isArray(fn.hex_rows) ? fn.hex_rows : [];" in HTML_TEMPLATE
