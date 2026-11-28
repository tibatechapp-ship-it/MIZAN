"""Wave 7-G fixture: AI-chain dangerous deserialization (NEVER executed).

Read-only corpus entry: the analyzer PARSES this file, it must never
RUN. The __main__ guard below raises SystemExit by construction — any
test that imports or executes this module fails loudly, proving the
non-execution invariant.

Positive sites (the ai-dangerous-deserialization rule, wave 7-G):
LangChain's documented opt-in flag unpickles chain/loader artifacts
saved with pickle — arbitrary code execution from untrusted AI-chain
files (OWASP LLM Top 10: supply-chain / insecure deserialization
family; methodology source, the way Bandit documents the B-rules).

Documented negatives (must stay silent, measured in
tests/test_nonexecuted_fixtures.py):
  - the safe_default call: flag absent (the API's safe default)
  - the explicitly_safe call: flag explicitly False
  - the safe_torch_weights call: torch.load with weights_only=True — the documented safe
    load form (torch-unsafe-load stays quiet by design)
"""
from langchain_community.load import load
import torch

CHAIN_PATH = "exported_chain.pkl"


def restore_chain(path=CHAIN_PATH):
    return load(path, allow_dangerous_deserialization=True)  # site 1


def restore_second(path):
    return load(path, secrets_from_env=False,
                allow_dangerous_deserialization=True)  # site 2


def safe_default(path):
    return load(path)  # negative: flag absent


def explicitly_safe(path):
    return load(path, allow_dangerous_deserialization=False)  # negative


def safe_torch_weights(path):
    return torch.load(path, weights_only=True)  # negative: safe form


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(
        "non-executed fixture: this corpus is parsed by the analyzer, "
        "never run (wave 7-B/7-G doctrine)")
