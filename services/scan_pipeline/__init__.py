"""Sequential scan pipeline with long-term memory (Phase 7).

scan -> validate (with developer feedback) -> record history (new / existing / fixed)
-> build report -> mechanical report checks -> save run. Phase 8 turns these steps into
a LangGraph workflow with the same building blocks.
"""
