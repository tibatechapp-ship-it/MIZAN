export default [
  {
    ignores: [
      "node_modules/**",
      ".venv/**",
      // Third-party snapshots are parser-evaluation inputs, not MIZAN app code.
      "experiments/a1-parser-spike/corpus/**",
      // Valid/invalid JS, TS and TSX samples are grammar fixtures checked by
      // the parser-spike harness, not by this generic ESLint quality pass.
      "experiments/a1-parser-spike/fixtures/**",
      "tests/rules/fixtures/nonpython/**",
    ],
  },
  {
    languageOptions: {
      // evaluate.mjs is the Node-based parser-spike harness.
      globals: {
        Buffer: "readonly",
        process: "readonly",
      },
    },
    rules: {
      "no-unused-vars": "warn",
      "no-undef": "error",
    },
  },
];
