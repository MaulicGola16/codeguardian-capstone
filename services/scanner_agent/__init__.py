"""Repo Scanner Agent (Phase 5).

Combines static-analysis evidence from analysis-mcp with LLM review of the riskiest files
(reading code through repo-mcp and guidance through the RAG tool), and returns candidate
findings in the shared Finding schema for the Code Validation Agent.
"""
