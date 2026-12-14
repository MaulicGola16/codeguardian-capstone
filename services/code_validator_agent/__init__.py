"""Code Validation Agent (Phase 6A).

Confirms or rejects each candidate finding by checking its evidence against the
repository, consulting developer feedback (known false positives) and asking the LLM
whether the issue is real, reachable and unmitigated, and what its severity should be.
"""
