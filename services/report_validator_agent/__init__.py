"""Report Validation Agent (Phase 6B draft).

Mechanical checks run in plain Python; the LLM is used only for judgement checks. The
result is either "approved" or a list of defects for the Report Generator to correct.
Phase 11 moves this agent to Foundry Agent Service.
"""
