"""RAG knowledge base for CodeGuardian AI (Phase 4).

Security guidance (OWASP, CWE, language guides, organisation standards and remediation
patterns) is chunked, embedded and stored in Azure AI Search, then retrieved with hybrid
(keyword plus vector) search so agents can ground and cite their findings.
"""
