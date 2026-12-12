"""Contract tests for AI/LLM and MCP security boundary analysis."""
import unittest

from mizan.ai_security import analyze_ai_security


class AISecurityTests(unittest.TestCase):
    def test_tracks_model_output_to_dynamic_execution(self):
        result = analyze_ai_security({
            "app.py": (
                "def handler(prompt):\n"
                "    answer = llm.invoke(prompt)\n"
                "    eval(answer)\n"
            )
        })
        self.assertTrue(any(
            item.kind == "model_output_to_dynamic_execution"
            for item in result.candidates
        ))

    def test_tracks_model_output_to_process_and_file_sinks(self):
        result = analyze_ai_security({
            "app.py": (
                "def handler(prompt, path):\n"
                "    answer = ollama.generate(prompt)\n"
                "    subprocess.run(answer, shell=True)\n"
                "    Path(path).write_text(answer)\n"
            )
        })
        kinds = {item.kind for item in result.candidates}
        self.assertIn("model_output_to_process_execution", kinds)
        self.assertIn("model_output_to_file_write", kinds)

    def test_tracks_untrusted_request_input_into_model_prompt(self):
        result = analyze_ai_security({
            "app.py": (
                "def handler(request):\n"
                "    prompt = request.json['prompt']\n"
                "    answer = llm.invoke(prompt)\n"
            )
        })
        self.assertIn(
            "untrusted_input_to_model_prompt",
            {item.kind for item in result.candidates},
        )

    def test_inventory_mcp_tool_declaration(self):
        result = analyze_ai_security({
            "tools.py": (
                "@mcp.tool()\n"
                "def delete_record(record_id: str):\n"
                "    return record_id\n"
            )
        })
        self.assertEqual(len(result.tools), 1)
        self.assertEqual(result.tools[0].function, "delete_record")
        self.assertIn("record_id", result.tools[0].parameters)

    def test_model_output_to_known_database_cursor_is_reported(self):
        result = analyze_ai_security({
            "app.py": (
                "def handler(prompt):\n"
                "    answer = llm.invoke(prompt)\n"
                "    cursor.execute(answer)\n"
            )
        })
        self.assertIn(
            "model_output_to_sql_execution",
            {item.kind for item in result.candidates},
        )

    def test_unrelated_execute_method_is_not_assumed_to_be_sql(self):
        result = analyze_ai_security({
            "app.py": (
                "def handler(prompt):\n"
                "    answer = llm.invoke(prompt)\n"
                "    helper.execute(answer)\n"
            )
        })
        self.assertNotIn(
            "model_output_to_sql_execution",
            {item.kind for item in result.candidates},
        )

    def test_unrecognized_model_method_is_not_treated_as_llm_source(self):
        result = analyze_ai_security({
            "app.py": "def handler(value):\n    result = helper.invoke(value)\n    eval(result)\n"
        })
        self.assertFalse(result.candidates)

    def test_unsupported_control_flow_is_visible(self):
        result = analyze_ai_security({
            "app.py": (
                "def handler(prompt):\n"
                "    answer = llm.invoke(prompt)\n"
                "    if enabled:\n"
                "        eval(answer)\n"
            )
        })
        self.assertIn(
            "ai_flow_control_flow_not_analyzed",
            {item["code"] for item in result.diagnostics},
        )
        self.assertFalse(result.execution_performed)


if __name__ == "__main__":
    unittest.main()
