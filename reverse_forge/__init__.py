__version__ = "0.0.1"
__version_info__ = (0, 0, 1)
__authoritative_version__ = "0.0.1"

from reverse_forge.firebase_sync import ensure_jwt_module as _ensure_jwt_module

_ensure_jwt_module()

from reverse_forge.scripting_api import ForgeScriptingWorkspace, open_binary as open, from_bytes

__all__ = ["__version__", "ForgeScriptingWorkspace", "open", "from_bytes"]
