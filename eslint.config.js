export default [
  {
    ignores: [
      "node_modules/**",
      ".venv/**",
      // These files are adversarial scanner fixtures, not application code.
      // Their syntax and intentionally suspicious identifiers are test data.
      "tests/rules/fixtures/nonpython/**",
    ],
  },
  {
    rules: {
      "no-unused-vars": "warn",
      "no-undef": "error",
    },
  },
];
