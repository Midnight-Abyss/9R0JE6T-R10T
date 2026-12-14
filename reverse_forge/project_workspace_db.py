"""Portable, versioned reverse-engineering project state (.rfdb).

The project file stores analyst-authored annotations, not the target binary.
Every project is bound to the SHA-256 of the exact binary it describes.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import os
import re
import tempfile
import time
from typing import Any, Dict, List


CURRENT_RFDB_VERSION = "1.0"
SUPPORTED_RFDB_VERSIONS = {CURRENT_RFDB_VERSION, "8.0.0-omniscient"}
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SYMBOL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_STRUCT_DEFINITION_RE = re.compile(
    r"^(?:typedef\s+)?struct(?:\s+([A-Za-z_][A-Za-z0-9_]{0,127}))?\s*"
    r"\{(.*)\}\s*([A-Za-z_][A-Za-z0-9_]{0,127})?\s*;?$",
    re.DOTALL,
)
_FIELD_DECLARATION_RE = re.compile(
    r"^(?:(?:const|volatile)\s+)?(?:(?:unsigned|signed)\s+)?"
    r"(?:char|short(?:\s+int)?|int|long(?:\s+long)?(?:\s+int)?|"
    r"float|double|bool|size_t|u?int(?:8|16|32|64)_t|"
    r"[A-Za-z_][A-Za-z0-9_]*)\s+\**\s*"
    r"[A-Za-z_][A-Za-z0-9_]*(?:\s*\[\s*[1-9][0-9]{0,5}\s*\])?$"
)


@dataclass
class BookmarkEntry:
    address: str
    category: str
    description: str
    created_at: int = field(default_factory=lambda: int(time.time()))


class ProjectWorkspaceDB:
    """Persist symbols, comments, bookmarks and recovered type definitions."""

    def __init__(self, binary_sha256: str = "", binary_name: str = "target.bin"):
        self.binary_sha256 = binary_sha256.lower().strip()
        self.binary_name = self._safe_binary_name(binary_name)
        self.symbol_renames: Dict[str, str] = {}
        self.comments: Dict[str, str] = {}
        self.bookmarks: List[BookmarkEntry] = []
        self.custom_structs: Dict[str, str] = {}

    @staticmethod
    def _safe_binary_name(binary_name: str) -> str:
        if not isinstance(binary_name, str):
            raise ValueError("Binary name must be a string")
        name = os.path.basename(binary_name)
        name = name.replace("*/", "* /").replace("\\", "_")
        name = "".join(ch if ch >= " " and ch != "\x7f" else " " for ch in name)
        name = " ".join(name.split())[:255]
        return name or "target.bin"

    @staticmethod
    def _norm_addr(addr: str | int) -> str:
        if isinstance(addr, bool):
            raise ValueError("Address must be an integer or numeric string")
        if isinstance(addr, int):
            value = addr
        else:
            raw = str(addr).strip().lower()
            if not raw:
                raise ValueError("Address is required")
            try:
                value = int(raw, 16) if raw.startswith("0x") else int(raw, 10)
            except ValueError as exc:
                raise ValueError(f"Invalid address: {addr!r}") from exc
        if value < 0 or value > 0xFFFFFFFFFFFFFFFF:
            raise ValueError("Address is outside the supported 64-bit range")
        return hex(value)

    @staticmethod
    def _validate_sha256(value: str) -> str:
        normalized = str(value or "").strip().lower()
        if normalized and not _SHA256_RE.fullmatch(normalized):
            raise ValueError("binary_sha256 must be a 64-character SHA-256 hex digest")
        return normalized

    def bind_binary(self, binary_sha256: str, binary_name: str) -> None:
        digest = self._validate_sha256(binary_sha256)
        if not digest:
            raise ValueError("A target SHA-256 is required to bind a project")
        self.binary_sha256 = digest
        self.binary_name = self._safe_binary_name(binary_name)

    def assert_binary_matches(self, binary_sha256: str) -> None:
        expected = self._validate_sha256(self.binary_sha256)
        actual = self._validate_sha256(binary_sha256)
        if not expected:
            raise ValueError("Project is not bound to a target binary")
        if expected != actual:
            raise ValueError("Project target hash mismatch; refusing to apply annotations")

    def rename_symbol(self, address: str | int, new_name: str) -> str:
        norm = self._norm_addr(address)
        if not isinstance(new_name, str):
            raise ValueError("Symbol name must be a string")
        candidate = new_name.strip()
        if not _SYMBOL_RE.fullmatch(candidate):
            raise ValueError("Symbol name must be a valid identifier of at most 128 characters")
        self.symbol_renames[norm] = candidate
        return candidate

    def set_comment(self, address: str | int, comment_text: str) -> None:
        norm = self._norm_addr(address)
        if not isinstance(comment_text, str):
            raise ValueError("Comment must be a string")
        comment = comment_text.strip()
        if len(comment) > 8192:
            raise ValueError("Comment exceeds 8192 characters")
        if comment:
            self.comments[norm] = comment
        else:
            self.comments.pop(norm, None)

    def add_bookmark(self, address: str | int, category: str, description: str) -> BookmarkEntry:
        norm = self._norm_addr(address)
        if not isinstance(category, str) or not isinstance(description, str):
            raise ValueError("Bookmark category and description must be strings")
        tag = category.strip().upper()
        note = description.strip()
        if not tag or len(tag) > 64:
            raise ValueError("Bookmark category must contain 1–64 characters")
        if len(note) > 2048:
            raise ValueError("Bookmark description exceeds 2048 characters")
        entry = BookmarkEntry(address=norm, category=tag, description=note)
        self.bookmarks.append(entry)
        return entry

    def define_custom_struct(self, struct_name: str, c_struct_definition: str) -> None:
        if not isinstance(struct_name, str) or not isinstance(c_struct_definition, str):
            raise ValueError("Struct name and definition must be strings")
        name = struct_name.strip()
        definition = c_struct_definition.strip()
        if not _SYMBOL_RE.fullmatch(name):
            raise ValueError("Struct name must be a valid identifier")
        if not definition or len(definition) > 32768:
            raise ValueError("Struct definition must contain 1–32768 characters")
        if any(ord(ch) < 0x20 and ch not in "\n\r\t" for ch in definition):
            raise ValueError("Struct definition contains forbidden control characters")
        if any(token in definition for token in ("#", "//", "/*", "*/")):
            raise ValueError("Struct definition cannot contain preprocessor directives or comments")
        match = _STRUCT_DEFINITION_RE.fullmatch(definition)
        if not match:
            raise ValueError("Struct definition must be a data-only C struct declaration")
        tag, body, alias = match.groups()
        if tag and tag != name and alias != name:
            raise ValueError("Struct tag or typedef alias must match the registered struct name")
        if alias and alias != name and tag != name:
            raise ValueError("Struct tag or typedef alias must match the registered struct name")
        fields = [field.strip() for field in body.split(";")]
        if fields and not fields[-1]:
            fields.pop()
        if not fields or any(not _FIELD_DECLARATION_RE.fullmatch(field) for field in fields):
            raise ValueError("Struct fields must be simple data-member declarations; code and directives are forbidden")
        self.custom_structs[name] = definition

    def apply_annotations_to_c_code(self, c_code: str) -> str:
        annotated = c_code
        for addr_hex, custom_name in self.symbol_renames.items():
            raw_hex = addr_hex[2:]
            annotated = annotated.replace(f"sub_{raw_hex}", custom_name)
        return annotated

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rfdb_version": CURRENT_RFDB_VERSION,
            "binary_name": self.binary_name,
            "binary_sha256": self.binary_sha256,
            "symbol_renames": dict(self.symbol_renames),
            "comments": dict(self.comments),
            "bookmarks": [asdict(bookmark) for bookmark in self.bookmarks],
            "custom_structs": dict(self.custom_structs),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ProjectWorkspaceDB":
        if not isinstance(data, dict):
            raise ValueError("Project payload must be a JSON object")
        version = str(data.get("rfdb_version", ""))
        if version not in SUPPORTED_RFDB_VERSIONS:
            raise ValueError(f"Unsupported .rfdb version: {version or 'missing'}")

        project = cls(
            binary_sha256=cls._validate_sha256(data.get("binary_sha256", "")),
            binary_name=str(data.get("binary_name", "target.bin")),
        )
        for field_name in ("symbol_renames", "comments", "custom_structs"):
            value = data.get(field_name, {})
            if not isinstance(value, dict):
                raise ValueError(f"{field_name} must be an object")
        for address, name in data.get("symbol_renames", {}).items():
            project.rename_symbol(address, name)
        for address, comment in data.get("comments", {}).items():
            project.set_comment(address, comment)
        for name, definition in data.get("custom_structs", {}).items():
            project.define_custom_struct(name, definition)

        bookmarks = data.get("bookmarks", [])
        if not isinstance(bookmarks, list) or len(bookmarks) > 10000:
            raise ValueError("bookmarks must be a list containing at most 10000 entries")
        for item in bookmarks:
            if not isinstance(item, dict):
                raise ValueError("Each bookmark must be an object")
            entry = project.add_bookmark(
                item.get("address", ""),
                item.get("category", ""),
                item.get("description", ""),
            )
            created_at = item.get("created_at", entry.created_at)
            if not isinstance(created_at, int) or created_at < 0:
                raise ValueError("Bookmark created_at must be a non-negative integer")
            entry.created_at = created_at
        return project

    def save_project(self, filepath: str) -> str:
        out_path = os.path.abspath(os.fspath(filepath))
        parent = os.path.dirname(out_path) or os.curdir
        os.makedirs(parent, exist_ok=True)
        fd, temp_path = tempfile.mkstemp(prefix=".rfdb-", suffix=".tmp", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(self.to_dict(), stream, indent=2, ensure_ascii=False)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_path, out_path)
        except Exception:
            try:
                os.unlink(temp_path)
            except OSError:
                pass
            raise
        return out_path

    @classmethod
    def load_project(cls, filepath: str) -> "ProjectWorkspaceDB":
        with open(filepath, "r", encoding="utf-8") as stream:
            data = json.load(stream)
        return cls.from_dict(data)

    def export_c_header(self) -> str:
        lines = [
            "/* Auto-generated Morrow recovered types */",
            f"/* Target: {self.binary_name} SHA-256: {self.binary_sha256 or 'unbound'} */",
            "#ifndef MORROW_RECOVERED_TYPES_H",
            "#define MORROW_RECOVERED_TYPES_H",
            "",
            "#include <stdint.h>",
            "#include <stddef.h>",
            "",
        ]
        for name, definition in sorted(self.custom_structs.items()):
            lines.append(definition if definition.endswith(";") else definition + ";")
            lines.append("")
        if self.symbol_renames:
            lines.append("/* Analyst-renamed function declarations (prototypes are placeholders). */")
            for address, name in sorted(self.symbol_renames.items()):
                comment = self.comments.get(address)
                if comment:
                    safe_comment = comment.replace("*/", "* /")
                    lines.append(f"/* VA: {address} */")
                    lines.append(f"/* Analyst comment: {safe_comment} */")
                lines.append(f"int64_t {name}(void);")
        lines.extend(["", "#endif"])
        return "\n".join(lines)

    def export_idapython_script(self) -> str:
        lines = ["# Morrow annotation import", "import idc", ""]
        lines.append("def apply_reverse_forge_annotations():")
        for address, name in sorted(self.symbol_renames.items()):
            lines.append(f"    idc.set_name({address}, {json.dumps(name)}, idc.SN_NOWARN)")
        for address, comment in sorted(self.comments.items()):
            lines.append(f"    idc.set_cmt({address}, {json.dumps(comment)}, 0)")
        if not self.symbol_renames and not self.comments:
            lines.append("    pass")
        lines.extend(["", "if __name__ == '__main__':", "    apply_reverse_forge_annotations()"])
        return "\n".join(lines)

    def export_ghidra_script(self) -> str:
        lines = [
            "# Morrow annotation import",
            "# @category ReverseForge",
            "from ghidra.program.model.symbol import SourceType",
            "",
            "def apply_annotations():",
            "    fm = currentProgram.getFunctionManager()",
            "    listing = currentProgram.getListing()",
        ]
        for address, name in sorted(self.symbol_renames.items()):
            lines.extend([
                f"    addr = toAddr({json.dumps(address)})",
                "    fn = fm.getFunctionAt(addr)",
                "    if fn is not None:",
                f"        fn.setName({json.dumps(name)}, SourceType.USER_DEFINED)",
            ])
        for address, comment in sorted(self.comments.items()):
            lines.append(f"    listing.setComment(toAddr({json.dumps(address)}), 0, {json.dumps(comment)})")
        lines.extend(["", "apply_annotations()"])
        return "\n".join(lines)
