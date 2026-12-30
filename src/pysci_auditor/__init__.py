"""PySci-Auditor: Strictly read-only two-layer Python code auditor (Ruff/BasedPyright/AST + scientific silent-bug probes with LLM triage handoff)."""

from pysci_auditor.config import DEFAULT_CONFIG, AppConfig

__all__ = ["AppConfig", "DEFAULT_CONFIG"]
__version__ = "0.4.1"
