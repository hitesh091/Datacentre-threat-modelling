"""LangGraph & LangChain agentic workflows for Track 2 Threat Modelling.

Modules
-------
- `llm_factory`: Unified Gemini provider (`ChatGoogleGenerativeAI` + `GeminiCLIChatModel`),
  `RateLimiter`, `UsageTracker`, and schema-enforced `invoke_structured()`.
- `exp1_reference_benchmark`: Q1 held-out Kubernetes threat benchmark across 3 agent setups.
- `exp2_stpa_sec_vs_stride`: Q2 4-step STPA-Sec vs. component STRIDE on SL5 facility.
- `exp3_threagile_extractor`: Q3 cyclic Threagile YAML extraction + validation/repair loop.
- `exp4_sl5_rand_mapper`: Q4 SL5 60 controls (+ ICD 705) mapped to RAND's 38 vectors.
- `exp5_attack_trees_bakeoff`: Q5 evidence-critic attack trees + 4-architecture Bake-Off.
"""
