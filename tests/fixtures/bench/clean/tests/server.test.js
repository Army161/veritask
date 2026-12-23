const test = require("node:test");
const assert = require("node:assert");
const { escapeHtml } = require("../src/html");
const { toCsv } = require("../src/csv");

test("escapeHtml neutralises markup", () => {
  assert.strictEqual(escapeHtml("<b>&"), "&lt;b&gt;&amp;");
});

test("toCsv quotes every cell", () => {
  assert.strictEqual(toCsv([{ id: 1, total: "9.50", created_at: "2026-01-01" }]).split("\n")[1], '"1","9.50","2026-01-01"');
});
