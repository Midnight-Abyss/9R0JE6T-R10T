from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]

def test_distribution_uses_morrow_identity_without_forge_named_commands():
    metadata = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'name = "morrow"' in metadata
    assert "Morrow" in metadata
    for command in (
        'morrow = "reverse_forge.cli:main"',
        'morrow-repl = "reverse_forge.repl:main"',
        'morrow-gui = "reverse_forge.gui_server:start_gui_workbench"',
        'morrow-app = "reverse_forge.desktop_app:main"',
        'morrow-verify-release = "reverse_forge.release_integrity:main"',
    ):
        assert command in metadata
    assert "reverse-forge =" not in metadata
    assert "abyssal-forge" not in metadata

def test_readme_presents_morrow_and_documents_internal_namespace():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert readme.startswith("# Morrow")
    assert "morrow" in readme
    assert "reverse_forge" in readme
    assert "Abyssal Forge" not in readme
    assert "reverse-forge" not in readme
