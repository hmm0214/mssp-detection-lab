"""AI-assisted alert triage for the MSSP lab.

A local LLM (Ollama) drafts a triage verdict for each new alert; a human analyst
reviews every verdict. Nothing here closes alerts or takes response actions.
"""
__version__ = "0.1.0"
