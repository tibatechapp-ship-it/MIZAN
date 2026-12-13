"""Regression tests for bounded interprocedural multi-hop tracing."""
from mizan.project_multihop import analyze_project_multihop


def project():
    return {
        "entry.py": "from service import first\nfirst(input())\n",
        "service.py": "from validator import second\ndef first(value):\n    second(value)\n",
        "validator.py": "from storage import final\ndef second(data):\n    final(data)\n",
        "storage.py": "def final(command):\n    eval(command)\n",
    }


def test_traces_three_function_boundaries_to_sink():
    result = analyze_project_multihop(project())
    assert result.status == "complete"
    assert len(result.candidates) == 1
    candidate = result.candidates[0]
    assert candidate["source"]["family"] == "input"
    assert candidate["sink"]["kind"] == "dynamic_evaluation"
    assert len(candidate["path"]) >= 3
    assert candidate["runtime_reachability"] == "not_assessed"


def test_keyword_argument_is_bound_to_real_parameter():
    sources = project()
    sources["entry.py"] = "from service import first\nfirst(value=input())\n"
    sources["service.py"] = "from validator import second\ndef first(value):\n    second(data=value)\n"
    assert len(analyze_project_multihop(sources).candidates) == 1


def test_non_tainted_argument_does_not_create_candidate():
    sources = project()
    sources["entry.py"] = "from service import first\nfirst('constant')\n"
    assert analyze_project_multihop(sources).candidates == ()


def test_cycle_is_reported_without_infinite_traversal():
    sources = {
        "entry.py": "from a import start\nstart(input())\n",
        "a.py": "from b import middle\ndef start(x):\n    middle(x)\n",
        "b.py": "from a import start\ndef middle(y):\n    start(y)\n",
    }
    result = analyze_project_multihop(sources, max_depth=8)
    assert result.status == "partial"
    assert "call_cycle_detected" in {d["code"] for d in result.diagnostics}


def test_depth_limit_is_fail_closed_and_diagnostic():
    result = analyze_project_multihop(project(), max_depth=1)
    assert result.status == "partial"
    assert "depth_limit_reached" in {d["code"] for d in result.diagnostics}


def test_invalid_limits_fail_closed():
    result = analyze_project_multihop(project(), max_nodes=0)
    assert result.status == "failed"
    assert result.candidates == ()


def test_control_flow_is_not_assumed_and_is_reported():
    sources = {
        "entry.py": "from worker import run\\nif flag:\\n    run(input())\\n",
        "worker.py": "def run(value):\\n    eval(value)\\n",
    }
    result = analyze_project_multihop(sources)
    assert result.candidates == ()
    assert result.status == "partial"
    assert "control_flow_not_analyzed" in {d["code"] for d in result.diagnostics}
