// node --test src/server/tests/code.test.js
const test = require("node:test");
const assert = require("node:assert");
const { tokenize, format } = require("../code.js");

const text = (lines) => lines.map((l) => l.map((t) => t.text).join("")).join("\n");

test("lines are re-indented by bracket depth", () => {
  const src = "async () => {\nconst a = await todoist.findTasks({\nlimit: 5,\n});\nif (a) {\nreturn a;\n}\n}";
  assert.strictEqual(
    text(format(src)),
    "async () => {\n  const a = await todoist.findTasks({\n    limit: 5,\n  });\n  if (a) {\n    return a;\n  }\n}",
  );
});

test("brackets inside strings, templates, comments and regexes do not count", () => {
  const src = [
    "async () => {",
    'const s = "{ not a block";',
    "const t = `x ${ {a: 1}.a } {`;",
    "// a comment with {",
    "const re = /[\\[{]/;",
    "const half = 4 / 2;",
    "return v.search(/[\\[{]/) + half;",
    "}",
  ].join("\n");
  const lines = text(format(src)).split("\n");
  assert.deepStrictEqual(lines.map((l) => l.length - l.trimStart().length), [0, 2, 2, 2, 2, 2, 2, 0]);
});

test("tokens are typed for colouring", () => {
  const types = (src) => tokenize(src).filter((t) => t.type !== "ws").map((t) => `${t.type}:${t.text}`);
  assert.deepStrictEqual(types('const x = "a"; // n'), ["keyword:const", "word:x", "punct:=", 'string:"a"', "punct:;", "comment:// n"]);
  assert.deepStrictEqual(types("return /a\\/b/g.test(s) / 2"), [
    "keyword:return", "regex:/a\\/b/g", "punct:.", "word:test", "punct:(", "word:s", "punct:)", "punct:/", "number:2",
  ]);
});

test("blank runs collapse to one line and indentation that was there is replaced", () => {
  assert.strictEqual(text(format("{\n\n\n        a;\n\n}\n\n")), "{\n\n  a;\n\n}");
});
