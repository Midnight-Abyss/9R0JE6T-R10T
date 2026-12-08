from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_distribution_uses_abyssal_forge_identity_and_preserves_legacy_commands():
    metadata = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'name = "abyssal-forge"' in metadata
    assert "Abyssal Forge" in metadata
    for command in (
        'abyssal-forge = "reverse_forge.cli:main"',
        'reverse-forge = "reverse_forge.cli:main"',
        'abyssal-forge-repl = "reverse_forge.repl:main"',
        'reverse-forge-repl = "reverse_forge.repl:main"',
    ):
        assert command in metadata


def test_readme_presents_new_product_name_and_documents_compatibility():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert readme.startswith("# Abyssal Forge")
    assert "abyssal-forge" in readme
    assert "reverse_forge" in readme
    assert "reverse-forge" in readme
