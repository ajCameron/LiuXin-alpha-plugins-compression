"""Real malformed containers and bombs, always isolated by the worker harness."""

import pytest

from security.corpus import cases
from security.runner import run_case


@pytest.mark.hostile
@pytest.mark.parametrize("case", cases(), ids=lambda case: case.name)
def test_hostile_corpus(case):
    result = run_case(case)
    assert result["passed"], {k: v for k, v in result.items() if k != "traceback"}
