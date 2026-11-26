"""Contract tests for the RFDB workbench lifecycle."""

from reverse_forge.gui_server import GUIWorkbenchHandler, HTML_TEMPLATE


def test_rfdb_import_is_authenticated_and_hash_bound():
    source = __import__("inspect").getsource(GUIWorkbenchHandler.do_POST)
    route = source[source.index('elif path == "/api/project/import":'):source.index('elif path == "/api/patch":')]
    assert "_get_auth_user()" in route
    assert "is_cryptographically_verified()" in route
    assert "can_modify()" in route
    assert "candidate.assert_binary_matches(digest)" in route


def test_rfdb_export_is_bound_to_loaded_binary():
    source = __import__("inspect").getsource(GUIWorkbenchHandler.do_GET)
    route = source[source.index('elif path == "/api/project/export":'):source.index('elif path == "/api/project/state":')]
    assert "_extract_and_validate_path(query)" in route
    assert "_bind_project_to_path(bin_path)" in route
    assert '"project": self.project_db.to_dict()' in route


def test_workbench_exposes_project_import_export_and_bookmark_actions():
    assert "exportProjectFile()" in HTML_TEMPLATE
    assert "importProjectFile(this.files[0])" in HTML_TEMPLATE
    assert "openBookmarkModal()" in HTML_TEMPLATE
    assert "'Authorization': 'Bearer ' + token" in HTML_TEMPLATE


def test_annotation_ui_waits_for_server_confirmation():
    rename = HTML_TEMPLATE[HTML_TEMPLATE.index("function openRenameModal()"):HTML_TEMPLATE.index("function openCommentModal()")]
    comment = HTML_TEMPLATE[HTML_TEMPLATE.index("function openCommentModal()"):HTML_TEMPLATE.index("function openPatchModal()")]
    assert "await fetchWorkbenchJson('/api/annotate'" in rename
    assert "await fetchWorkbenchJson('/api/annotate'" in comment
    assert "SYMBOL RENAMED AND PERSISTED" in rename
    assert "COMMENT PERSISTED" in comment


def test_server_does_not_implicitly_select_bin_ls():
    import inspect
    source = inspect.getsource(__import__("reverse_forge.gui_server", fromlist=["start_gui_workbench"]).start_gui_workbench)
    assert 'binary_path = "/bin/ls"' not in source

def test_in_memory_project_workspaces_are_isolated_by_binary_hash(monkeypatch):
    from reverse_forge.provenance import ProvenanceManager

    monkeypatch.setattr(GUIWorkbenchHandler, "project_dbs", {})
    monkeypatch.setattr(GUIWorkbenchHandler, "project_db", __import__(
        "reverse_forge.project_workspace_db", fromlist=["ProjectWorkspaceDB"]
    ).ProjectWorkspaceDB())
    monkeypatch.setattr(
        ProvenanceManager,
        "compute_hashes",
        staticmethod(lambda path: {"sha256": ("a" if path == "binary-a" else "b") * 64}),
    )
    handler = GUIWorkbenchHandler.__new__(GUIWorkbenchHandler)

    handler._bind_project_to_path("binary-a")
    handler.project_db.rename_symbol(0x1000, "first_binary_symbol")
    first_project = handler.project_db

    handler._bind_project_to_path("binary-b")
    assert handler.project_db is not first_project
    assert handler.project_db.symbol_renames == {}

    handler._bind_project_to_path("binary-a")
    assert handler.project_db.symbol_renames["0x1000"] == "first_binary_symbol"

