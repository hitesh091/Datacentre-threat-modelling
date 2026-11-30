"""SL5-ThreatBench (`tm_research`): Track 2 Agentic Threat Modelling Research Package.

Built for the Apart Research x Security Level 5 (SL5) Sprint (Track 2: Threat Modelling).

Package Layout
--------------
- `tm_research.schemas`: Pydantic v2 contracts for Q1-Q5 structured LLM outputs.
- `tm_research.agents`: Unified Gemini/LangChain model factory (`llm_factory.py`) and
  the 5 LangGraph `StateGraph` workflows (`exp1`..`exp5`).
- `tm_research.eval`: Deterministic matching, agreement statistics (Jaccard, Fleiss' kappa),
  Threagile schema/scope validation, human-audit sampling, and 300 DPI Matplotlib figures.
"""

__version__ = "0.1.0"
