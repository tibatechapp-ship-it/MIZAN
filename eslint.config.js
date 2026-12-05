export default [
  {
    ignores: [
      "node_modules/**",
      ".venv/**",
      // These files are adversarial scanner fixtures, not application code.
      // Their syntax and intentionally suspicious identifiers are test data.
      "tests/rules/fixtures/nonpython/**",
      // Pinned third-party sources and intentionally invalid parser fixtures
      // are analyzer input data, not MIZAN's own JavaScript application code.
      "experiments/a1-parser-spike/corpus/**",
      "experiments/a1-parser-spike/fixtures/**",
    ],
  },
  {
    files: ["experiments/a1-parser-spike/evaluate.mjs"],
    languageOptions: {
      // This evaluator is executable project tooling, unlike the vendored
      // corpus above. Keep it linted with only the Node globals it uses.
      globals: {
        Buffer: "readonly",
        process: "readonly",
      },
    },
  },
  {
    rules: {
      "no-unused-vars": "warn",
      "no-undef": "error",
    },
  },
];
