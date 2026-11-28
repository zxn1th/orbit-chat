// Minimal ESLint flat config for Orbit Chat.
// Deliberately conservative: this codebase has an established style and was
// not written for ESLint, so we only enable correctness rules that do not
// force architectural rewrites or mass reformatting.
export default [
  {
    ignores: [
      "node_modules/**",
      "data/**",
      "private-uploads/**",
      "backups/**",
      "coverage/**",
      "public/qrcode.js",
      "public/livekit-client.js",
      "public/livekit-e2ee-worker.js"
    ]
  },
  {
    files: ["**/*.js"],
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: "script"
    },
    rules: {
      "no-dupe-keys": "error",
      "no-dupe-args": "error",
      "no-duplicate-case": "error",
      "no-unreachable": "error",
      "no-cond-assign": "error",
      "no-constant-condition": "off",
      "no-empty": "off",
      "no-unused-vars": ["warn", { args: "none", caughtErrors: "none", varsIgnorePattern: "^_" }]
    }
  },
  {
    files: [
      "scripts/recovery-words-entry.js",
      "scripts/social-recovery-entry.js",
      "scripts/livekit-entry.js",
      "scripts/livekit-worker-entry.js",
    ],
    languageOptions: {
      sourceType: "module"
    }
  }
];
