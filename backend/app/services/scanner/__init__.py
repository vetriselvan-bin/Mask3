"""Automated PII scanner (Phase 3).

Modules: ``name_rules`` (column-name signal), ``validators`` (value checks and checksums), ``freetext`` (aggregate
pattern counts for free text / JSON), ``engine`` (evidence scoring and classification), ``store`` (metadata DB),
``service`` (background job). Sampled values never leave the engine: results hold labels, scores and value-free
reasons only.
"""
