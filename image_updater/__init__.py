"""Generic container-image updater with a fail-closed vulnerability gate.

Stdlib-only package: discovers pinned image refs in a compose tree, selects
newer compatible tags, gates candidates through NIST NVD, OSV.dev and an
optional SBOM/package fallback, and rewrites pins atomically.
"""

__version__ = "2.0.0"

__all__ = ["__version__"]
