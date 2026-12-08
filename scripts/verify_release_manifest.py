"""Source-checkout wrapper for the installed release-integrity verifier."""
from reverse_forge.release_integrity import main

if __name__ == "__main__":
    raise SystemExit(main())
