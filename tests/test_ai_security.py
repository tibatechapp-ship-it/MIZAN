"""Tests for static AI/LLM and MCP security boundary candidates."""
import unittest

from mizan.ai_security import analyze_ai_security


class AISecurityTests(unittest.TestCase):
    def test_untrusted_request_input_to_model_is_reported(self):
        result = analyze_ai_security({
            "app.py": (
                "def handle(request):\n"
                "    prompt = request.args.get('q')\n"
                "    response = client.chat.completions.create(messages=prompt)\n"
            ),
        })
        self.assertIn("untrusted_input_to_model", {item.kind for item in result.findings})
        self.assertFalse(result.execution_performed)

    def test_untrusted_alias_is_tracked_to_model_call(self):
        result = analyze_ai_security({
            "app.py": (
                "def handle(request):\n"
                "    prompt = request.args.get('q')\n"
                "    model_input = prompt\n"
                "    response = client.chat.completions.create(messages=model_input)\n"
            ),
        })
        self.assertIn(
            "untrusted_input_to_model",
            {item.kind for item in result.findings},
        )

    def test_augmented_request_alias_is_reported_at_model_call(self):
        result = analyze_ai_security({
            "app.py": (
                "def handle(request):\\n"
                "    prompt = 'system prompt'\\n"
                "    prompt += request.args.get('q')\\n"
                "    client.chat.completions.create(messages=prompt)\\n"
            ),
        })
        self.assertIn(
            "untrusted_input_to_model",
            {item.kind for item in result.findings},
        )

    def test_augmented_model_output_alias_remains_tainted_for_sink(self):
        result = analyze_ai_security({
            "app.py": (
                "def handle():\\n"
                "    response = client.chat.completions.create(messages='safe')\\n"
                "    response += 'suffix'\\n"
                "    eval(response)\\n"
            ),
        })
        self.assertIn(
            "model_output_to_dynamic_execution",
            {item.kind for item in result.findings},
        )

    def test_model_output_to_eval_is_reported(self):
        result = analyze_ai_security({
            "app.py": (
                "response = client.responses.create(input='hello')\n"
                "payload = response\n"
                "eval(payload)\n"
            ),
        })
        self.assertIn("model_output_to_dynamic_execution", {
            item.kind for item in result.findings
        })

    def test_mcp_tool_output_to_process_sink_is_reported(self):
        result = analyze_ai_security({
            "app.py": (
                "tool_result = mcp.call_tool('search', {})\n"
                "subprocess.run(tool_result, shell=True)\n"
            ),
        })
        self.assertIn("tool_output_to_process_execution", {
            item.kind for item in result.findings
        })

    def test_direct_model_call_inside_sink_is_reported(self):
        result = analyze_ai_security({
            "app.py": "eval(client.responses.create(input='x'))\n"
        })
        self.assertIn("model_output_to_dynamic_execution", {
            item.kind for item in result.findings
        })

    def test_aliases_are_tracked_only_within_straight_line_scope(self):
        result = analyze_ai_security({
            "app.py": (
                "response = client.responses.create(input='x')\n"
                "if enabled:\n"
                "    pass\n"
                "eval(response)\n"
            ),
        })
        self.assertFalse(any(
            item.kind == "model_output_to_dynamic_execution"
            for item in result.findings
        ))
        self.assertIn("control_flow_not_analyzed", {
            item["code"] for item in result.diagnostics
        })

    def test_invalid_and_unsupported_sources_are_explicit(self):
        with self.assertRaises(ValueError):
            analyze_ai_security({"../bad.py": "x = 1"})
        result = analyze_ai_security({"app.ts": "const x = 1;"})
        self.assertEqual(result.status, "partial")
        self.assertIn("unsupported_language", {
            item["code"] for item in result.diagnostics
        })


if __name__ == "__main__":
    unittest.main()
