// Formats a snippet for the run view: splits JavaScript into tokens (strings, template
// literals, comments, regex literals, words, numbers, punctuation), re-indents every line by
// bracket depth, and marks tokens for colouring. Pure functions: the view inserts the result
// as text nodes, and tests run it in node.
(function (root) {
  const KEYWORDS = new Set(
    ("async await break case catch class const continue default delete do else export extends " +
      "false finally for function if import in instanceof let new null of return switch this " +
      "throw true try typeof undefined var void while yield").split(" "),
  );
  // After these, a `/` starts a regex literal rather than a division.
  const BEFORE_REGEX = new Set("( , = : [ ! & | ? { } ; + - * % < > ~ ^ =>".split(" "));
  const REGEX_AFTER_WORD = new Set(["return", "typeof", "case", "do", "else", "in", "of", "void", "yield", "await"]);

  /** Tokens of `src`: {type, text}, where type is ws, nl, comment, string, regex, word, keyword, number or punct. */
  function tokenize(src) {
    const out = [];
    let i = 0;
    let prev = null; // last significant token
    const push = (type, text) => {
      out.push({ type, text });
      if (type !== "ws" && type !== "nl" && type !== "comment") prev = { type, text };
    };
    while (i < src.length) {
      const c = src[i];
      const rest = src.slice(i);
      if (c === "\n") { push("nl", c); i++; continue; }
      if (c === " " || c === "\t" || c === "\r") {
        const m = rest.match(/^[ \t\r]+/)[0];
        push("ws", m); i += m.length; continue;
      }
      if (rest.startsWith("//")) {
        const end = src.indexOf("\n", i);
        const text = end < 0 ? rest : src.slice(i, end);
        push("comment", text); i += text.length; continue;
      }
      if (rest.startsWith("/*")) {
        const end = src.indexOf("*/", i + 2);
        const text = end < 0 ? rest : src.slice(i, end + 2);
        push("comment", text); i += text.length; continue;
      }
      if (c === '"' || c === "'") {
        let j = i + 1;
        while (j < src.length && src[j] !== c && src[j] !== "\n") j += src[j] === "\\" ? 2 : 1;
        push("string", src.slice(i, j + 1)); i = j + 1; continue;
      }
      if (c === "`") {
        // Up to the closing backtick, skipping ${…} with nested braces and strings inside.
        let j = i + 1;
        while (j < src.length && src[j] !== "`") {
          if (src[j] === "\\") { j += 2; continue; }
          if (src[j] === "$" && src[j + 1] === "{") {
            let depth = 1;
            j += 2;
            while (j < src.length && depth > 0) {
              if (src[j] === "{") depth++;
              else if (src[j] === "}") depth--;
              else if (src[j] === "\\") j++;
              j++;
            }
            continue;
          }
          j++;
        }
        push("string", src.slice(i, j + 1)); i = j + 1; continue;
      }
      if (c === "/" && (!prev || (prev.type === "punct" && BEFORE_REGEX.has(prev.text)) || (prev.type === "keyword" && REGEX_AFTER_WORD.has(prev.text)))) {
        let j = i + 1;
        let inClass = false;
        while (j < src.length && src[j] !== "\n") {
          if (src[j] === "\\") { j += 2; continue; }
          if (src[j] === "[") inClass = true;
          else if (src[j] === "]") inClass = false;
          else if (src[j] === "/" && !inClass) break;
          j++;
        }
        j++;
        while (j < src.length && /[a-z]/i.test(src[j])) j++;
        push("regex", src.slice(i, j)); i = j; continue;
      }
      const word = rest.match(/^[A-Za-z_$][\w$]*/);
      if (word) { push(KEYWORDS.has(word[0]) ? "keyword" : "word", word[0]); i += word[0].length; continue; }
      const num = rest.match(/^(0x[\da-f]+|\d[\d_]*(\.\d+)?(e[+-]?\d+)?n?)/i);
      if (num) { push("number", num[0]); i += num[0].length; continue; }
      const op = rest.match(/^(=>|\.\.\.|===|!==|==|!=|<=|>=|&&|\|\||\?\?|\?\.|[^\s\w])/);
      push("punct", op[0]); i += op[0].length;
    }
    return out;
  }

  /**
   * Lines of `src`, re-indented two spaces per open bracket; each line is a list of
   * {type, text} pieces, its indentation a leading ws piece.
   */
  function format(src) {
    const lines = [[]];
    for (const t of tokenize(src.replace(/\t/g, "  "))) {
      if (t.type === "nl") lines.push([]);
      else if (t.type === "comment" && t.text.includes("\n")) {
        const parts = t.text.split("\n");
        parts.forEach((p, k) => { if (k) lines.push([]); lines[lines.length - 1].push({ type: "comment", text: p.trim() }); });
      } else lines[lines.length - 1].push(t);
    }
    // Each open bracket remembers the indentation of its line: the lines inside sit one level
    // deeper, however many brackets that line opened, and a line that starts by closing them
    // goes back to the line that opened the outermost one.
    const open = [];
    const out = [];
    for (const line of lines) {
      const body = line.filter((t, k) => !(k === 0 && t.type === "ws"));
      while (body.length && body[body.length - 1].type === "ws") body.pop();
      if (!body.length) { if (out.length && out[out.length - 1].length) out.push([]); continue; }
      let indent = open.length ? open[open.length - 1] + 1 : 0;
      let k = 0;
      for (; k < body.length && body[k].type === "punct" && ")]}".includes(body[k].text); k++) {
        if (open.length) indent = open.pop();
      }
      out.push([{ type: "ws", text: "  ".repeat(indent) }, ...body]);
      for (const t of body.slice(k)) {
        if (t.type !== "punct") continue;
        if ("([{".includes(t.text)) open.push(indent);
        else if (")]}".includes(t.text)) open.pop();
      }
    }
    while (out.length && !out[out.length - 1].length) out.pop();
    return out;
  }

  const api = { tokenize, format };
  if (typeof module !== "undefined") module.exports = api;
  else root.ComposerCode = api;
})(globalThis);
