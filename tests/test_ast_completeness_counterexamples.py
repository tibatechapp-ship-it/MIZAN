"""Counterexample tests for PR #48 AST completeness and propagation.

These tests specify observable guarantees, not implementation details.  They are
intentionally added before fixes so CI can expose the current behavior.
"""
import sys
import unittest

from mizan.call_graph import analyze_python_call_graph
from mizan.repository_analysis import analyze_python_repository
from mizan.symbols import analyze_python_symbols


class PatternMatchingCompletenessTests(unittest.TestCase):
    def test_capture_pattern_is_registered_and_guard_names_are_references(self):
        result = analyze_python_symbols(
            "def route(subject):\n"
            "    match subject:\n"
            "        case item if validate(item):\n"
            "            consume(item)\n"
        )
        item_symbols = [symbol for symbol in result.symbols if symbol.name == "item"]
        self.assertTrue(item_symbols, "capture pattern must create a symbol")
        item_refs = [ref for ref in result.references if ref.name == "item"]
        self.assertTrue(item_refs, "guard/body uses of capture must be references")
        validate_refs = [ref for ref in result.references if ref.name == "validate"]
        self.assertEqual(len(validate_refs), 1, "guard call must be inventoried")
        self.assertTrue(
            any(ref.symbol_id == item_symbols[0].symbol_id for ref in item_refs),
            "capture uses must resolve to the capture symbol",
        )

    def test_mapping_and_sequence_captures_are_registered(self):
        result = analyze_python_symbols(
            "def unpack(value):\n"
            "    match value:\n"
            "        case {'id': item}:\n"
            "            consume(item)\n"
            "        case [first, *rest]:\n"
            "            consume(first, rest)\n"
        )
        names = {symbol.name for symbol in result.symbols}
        self.assertTrue({"item", "first", "rest"} <= names)

    def test_capture_does_not_resolve_to_same_named_outer_binding(self):
        result = analyze_python_symbols(
            "def route(subject):\n"
            "    item = external_item\n"
            "    match subject:\n"
            "        case item if validate(item):\n"
            "            consume(item)\n"
        )
        item_symbols = [symbol for symbol in result.symbols if symbol.name == "item"]
        self.assertGreaterEqual(len(item_symbols), 1)
        self.assertTrue(
            any(span.start_line == 4 for span in item_symbols[0].declarations),
            "capture must be recorded as an additional definition event on the local binding",
        )
        refs = [ref for ref in result.references if ref.name == "item"]
        self.assertTrue(refs)
        self.assertTrue(
            any(ref.symbol_id == item_symbols[-1].symbol_id for ref in refs),
            "capture reference must not silently bind to the pre-match value",
        )

    def test_supported_mapping_pattern_and_guard_are_fully_analyzed(self):
        result = analyze_python_symbols(
            "match payload:\n"
            "    case {'key': captured} if check(captured):\n"
            "        consume(captured)\n"
        )
        self.assertEqual(
            result.status,
            "complete",
            "supported mapping captures and guards must be included in analysis",
        )

    def test_capture_binding_is_uncertain_after_match_join(self):
        result = analyze_python_symbols(
            "def route(subject):\\n"
            "    match subject:\\n"
            "        case item:\\n"
            "            consume(item)\\n"
            "    return item\\n"
        )
        after = [
            ref for ref in result.references
            if ref.name == "item" and ref.span.start_line == 5
        ]
        self.assertEqual(len(after), 1)
        self.assertEqual(after[0].resolution, "ambiguous-rebound")
        self.assertIsNone(after[0].symbol_id)

    def test_or_pattern_does_not_invent_capture_symbols(self):
        result = analyze_python_symbols(
            "def classify(value):\n"
            "    match value:\n"
            "        case 1 | 2:\n"
            "            consume(value)\n"
        )
        names = {symbol.name for symbol in result.symbols}
        self.assertNotIn("case", names)
        self.assertNotIn("pattern", names)
        self.assertIn("value", names)

    def test_assignments_in_multiple_cases_are_uncertain_after_join(self):
        result = analyze_python_symbols(
            "def choose(value):\n"
            "    state = 'initial'\n"
            "    match value:\n"
            "        case 1:\n"
            "            state = 'one'\n"
            "        case 2:\n"
            "            state = 'two'\n"
            "    consume(state)\n"
        )
        references = [
            ref for ref in result.references if ref.name == "state"
        ]
        self.assertTrue(references)
        self.assertEqual(references[-1].resolution, "ambiguous-rebound")


class ExceptionGroupControlFlowTests(unittest.TestCase):
    def test_except_star_assignment_is_uncertain_after_handler_join(self):
        result = analyze_python_symbols(
            "def process():\n"
            "    result = 'original'\n"
            "    try:\n"
            "        perform()\n"
            "    except* ValueError:\n"
            "        result = 'recovered'\n"
            "    consume(result)\n"
        )
        reference = [
            ref for ref in result.references
            if ref.name == "result" and ref.span.start_line == 7
        ]
        self.assertEqual(len(reference), 1)
        self.assertEqual(reference[0].resolution, "ambiguous-rebound")

    def test_except_star_target_cleanup_is_not_treated_as_live_binding(self):
        result = analyze_python_symbols(
            "try:\n"
            "    raise ExceptionGroup('errors', [ValueError()])\n"
            "except* ValueError as error:\n"
            "    consume(error)\n"
            "consume(error)\n"
        )
        after = [
            ref for ref in result.references
            if ref.name == "error" and ref.span.start_line == 5
        ]
        self.assertEqual(len(after), 1)
        self.assertIn(after[0].resolution, {"unresolved", "ambiguous-rebound"})


@unittest.skipUnless(sys.version_info >= (3, 12), "PEP 695 syntax requires Python 3.12+")
class GenericTypeParameterTests(unittest.TestCase):
    def test_function_type_parameter_has_its_own_binding(self):
        result = analyze_python_symbols(
            "def identity[T](value: T) -> T:\n"
            "    return value\n"
        )
        type_symbols = [
            symbol for symbol in result.symbols
            if symbol.name == "T" and symbol.kind == "type_parameter"
        ]
        self.assertEqual(len(type_symbols), 1)
        self.assertNotEqual(type_symbols[0].scope_id, result.scopes[0].scope_id)
        type_refs = [ref for ref in result.references if ref.name == "T"]
        self.assertEqual(len(type_refs), 2)
        self.assertTrue(
            all(ref.symbol_id == type_symbols[0].symbol_id for ref in type_refs)
        )

    def test_type_parameter_bound_calls_are_visible_to_call_graph(self):
        result = analyze_python_call_graph(
            "def factory():\n"
            "    return int\n"
            "def identity[T: factory()](value: T) -> T:\n"
            "    return value\n"
        )
        calls = [call for call in result.calls if call.callee_name == "factory"]
        self.assertEqual(
            len(calls), 1,
            "call graph must visit calls embedded in generic type parameter bounds",
        )


class CompletenessPropagationTests(unittest.TestCase):
    SOURCE = (
        "def consume(value):\n"
        "    return value\n"
        "def dispatch(payload):\n"
        "    exec('dynamic = payload')\n"
        "    return consume(payload)\n"
    )

    def test_symbol_incompleteness_propagates_to_call_graph(self):
        symbols = analyze_python_symbols(self.SOURCE)
        graph = analyze_python_call_graph(self.SOURCE)
        self.assertNotEqual(symbols.status, "complete")
        self.assertNotEqual(graph.status, "complete")

    def test_symbol_incompleteness_propagates_to_repository(self):
        result = analyze_python_repository({"app.py": self.SOURCE})
        self.assertEqual(result.status, "partial")


if __name__ == "__main__":
    unittest.main()
