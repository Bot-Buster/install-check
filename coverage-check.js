#!/usr/bin/env node
'use strict';
/* Bot Buster install check: which of a website's actions already have Bot Buster in the code, and which do not.

   It runs the scan (scan.js, read only) and then reads the same folder for the two install marks the Bot Buster
   install guide puts in a page:
     - the Quick Check script tag (src ending in quick-check-inject...js, or id="botbuster-script") and its
       data-action-id, which names the id of the button the Quick Check protects;
     - data-bb-track-tack="<action name>" on a button or inside a form.
   The pinned install code (Integrity Armor) counts as the Quick Check script tag: an inline <script> with no src whose
   text sets s.id = 'botbuster-script', its action id read from its data line ('action-id': '<id>'). Neither mark counts
   inside a comment, and a loader in a script of a type the browser does not run (text/plain, a template) is not counted.
   Each action comes back as:
     protected    a Quick Check script tag on its page names its button id, or it carries data-bb-track-tack and a Quick Check
                  script tag is on its page;
     incomplete   one of those marks is there, but the code does not show the script tag on the action's page. reason says
                  it in words, reasonCode in one word: no_script, script_elsewhere, id_elsewhere, other_button (the
                  script tag of another page names the same id for a button of its own), or same_page (the same, and that
                  button is on this page too);
     unprotected  neither mark.
   On its page means: in the action's own file, or in a file the code shows on the same page (an include, an import, a
   template, a layout above it, the app's own page). A file that several pages show counts as soon as one of them has the
   script tag.
   A file that is too large, past the limit of files, or in a folder or file that cannot be opened, is not read. The
   report says how many there are, and a check that can fail (--fail-on) fails for them, because nothing is known about
   their actions.
   It reads the code only. A script tag added outside the code (a tag manager, a CMS setting) is not seen, so the report
   says "not found in the code", never "not protected on the live site".
   For Integrity Armor it also reports:
     installCode  the files with the pinned install code, with the plain script tag, and with a script added from code
                  (s.src = '...quick-check-inject...js' and no tag or pinned loader in that file);
     passCheck    for each form with an email field, whether the server pass check runs in the code that receives
                  it: found (passCheckFile names that file), notCalled (that code holds the pass check code but
                  nothing calls it; passCheckFile names the file), elsewhere (a pass check is in the code, but this
                  check could not match it to the code that receives this form, so a person checks that code) or
                  missing (no pass check in the PHP, Node.js or Python code). It is null for every other action.
     passCheckFiles      the files with the pass check code or a call of it, and their language;
     passCheckNotCalled  the files whose pass check code nothing calls;
     serverKeyInBrowser  browser code that sets the X-BB-Server-Key header, which anyone can read: the scripts of a
                         page, and a script file in a public, static, assets, js, components or client folder (not
                         under api, not a +server, route or middleware file) or one that starts with 'use client'.
   The pass check code is the X-BB-Server-Key header and a qc_pass value written as code, as the PHP, Node.js and
   Python pass check code from Bot Buster has them; a comment, a string, and in PHP the page outside <?php ... ?>, do
   not count. It runs where it is written outside a named function, in a function a framework calls (an export named
   POST, GET, handler, action, load and the like, a default export, module.exports, or a Python function under a
   decorator), and where a function that holds it is called: botBusterPassIsValid or bot_buster_pass_is_valid from
   any file, any other name from its own file. A function that holds it and that nothing calls or names is not
   called. A form is tied to the code that receives it by its action, or by its first submit button's formaction: no
   action, or one built by code, means its own file or the +page.server file beside a SvelteKit +page; a mailto:
   address means no file; the first page ('/', or a full address with no path) means an index or route file at the
   top or in a public, public_html, www, htdocs, html, web or webroot folder above the form, or a route for '/'; any
   other path means the file at that path, a file whose route ends with it (the file's path without its extension, a
   .get/.post method part and a last route, index, +server or +page.server part), or a route a file defines
   (app.post('/contact', ...), @app.route('/contact'), path('contact/', ...): a post, route, all, any, api_route,
   add_url_rule, path or re_path call with the path in quotes, and not a client call such as axios.post or
   requests.post). A route counts only when its own handler runs the pass check: the code in its call, the function
   under its decorator, or a function of its file that it names. A file tied by its path counts only when it runs the
   pass check and defines no route, and when several files are tied each one must. A form with method="get" is not
   tied to a post route. A relative path must end with the route, and a full address is read by its path only. Python
   files (.py, not in site-packages or dist-packages) are read for the pass check only, with the same size and count
   limits; the ones that are not read are counted in pythonFilesNotRead (pythonFilesPastLimit says files past the
   limit of files were not read) and never fail a check, because the pass check does not change the result of
   --fail-on. Each file is read once and each form looks only at the files and routes whose last part is the last
   part of its path, so the time grows with the size of the code, not with forms times files.

   Used three ways: as a module (checkRepo), as a command line (node coverage-check.js <folder>), and inside the GitHub
   Action and the GitLab CI/CD component. Like scan.js it has no dependency, no network, no child process and no write:
   it prints to standard output and the caller decides where the report goes. Tags are read with scan.js's reader, in
   linear time, so one hostile page cannot stall the check. */
const fs = require('fs');
const path = require('path');
const { scanRepo, reader, tagsOf, SKIP_DIRS, MAX_FILE_BYTES } = require('./scan.js');

const EXTS = new Set(['.html', '.htm', '.svelte', '.vue', '.jsx', '.tsx', '.js', '.ts', '.php', '.erb', '.hbs', '.ejs',
  '.twig', '.liquid', '.cshtml', '.razor', '.astro', '.mjs', '.cjs']);
const MAX_FILES = 5000;
const MAX_ROWS = 200;
const FAIL_ON = ['none', 'unprotected-qc', 'unprotected'];
const FORMATS = ['md', 'json', 'outputs'];

const SCRIPT_OPEN = /<script\b/gi;
const SCRIPT_CLOSE = /<\/script\s*>/gi;
const SCRIPT_MARK = /quick-check-inject[\w.-]{0,100}\.js|\bid\s*=\s*["']?botbuster-script\b/i;
const SCRIPT_LOADER = /["'`][^"'`\s]{0,300}?quick-check-inject[\w.-]{0,100}\.js["'`]/i; // a script added from code: s.src = '...'
// A comment opens: HTML, a server template (<%-- --%>, {{-- --}}, {{!-- --}}), a block comment or a line comment. A slash
// pair right after a colon or a quote is an address, and a slash and a star right after a letter is a file type (image/*).
const COMMENT_OPEN = /<!--|<%--|\{\{!?--|\/\*(?<=(?:^|[\s;{}(,>])\/\*)|\/\/(?<=(?:^|[;{})]|<\?(?:php)?)[ \t]*\/\/)/gm;
const COMMENT_CLOSE = { '<!--': '-->', '<%--': '--%>', '{{--': '--}}', '{{!--': '--}}', '/*': '*/', '//': '\n' };
const SCRIPT_OR_CODE_END = /<\/?script\b|\?>/gi;
const ACTION_ID = /\bdata-action-id\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
const TRACK_TACK = /\bdata-bb-track-tack\s*=/i;
const PIN_MARK = /\bs\.id\s*=\s*(['"])botbuster-script\1/;
const PIN_ACTION = /(['"])action-id\1\s*:\s*(['"])([^'"\\\r\n<]{1,100})\2/;
const SRC_ATTR = /\ssrc\s*=/i;
const TYPE_ATTR = /\stype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i;
// Tested on the trimmed value: no space pattern on either side, so a value of many spaces cannot make it backtrack.
const JS_TYPE = /^(?:text\/javascript|application\/javascript|text\/ecmascript|application\/ecmascript|module)?$/i;
const ID_ATTR = /\bid\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>{}]+))/i;
const BUTTON_OR_INPUT = /<(?:button|input)\b/gi;
const SUBMIT_TYPE = /\btype\s*=\s*["']?(?:submit|image)\b/i;
// The server pass check, as code: the X-BB-Server-Key header name in a string of its own ('X-BB-Server-Key', or
// 'X-BB-Server-Key: ' in PHP) and qc_pass as a key ('qc_pass' => in PHP, 'qc_pass': in Python, qc_pass: in Node.js).
// A note or a TODO that names them has neither form. A part counts only where lexCode keeps its first character, so
// never in a comment or inside a longer string.
const PASS_HEADER = /(['"])x-bb-server-key(?::[^'"\r\n]{0,200})?\1/gi;
const PASS_KEY = /(['"])qc_pass\1\s*(?:=>|:)|\bqc_pass\s*:/g;
// The header set by code in the browser: an object key, or a setRequestHeader, set or append call.
const HEADER_SENT = /(['"])x-bb-server-key\1\s*:|\b(?:setRequestHeader|set|append)\s*\(\s*(['"])x-bb-server-key\2/gi;
// The two pass check functions of AI Install's code. Each runs only where it is called.
const HELPERS = ['botBusterPassIsValid', 'bot_buster_pass_is_valid'];
const PYTHON = new Set(['.py']); // read for the pass check only
const NODE_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.jsx', '.tsx']);
// Code that runs in the browser: a page, a component or a template (only its <script> parts are read, so the server code
// of a template is not), and a script in a folder the browser loads it from, unless it has a server name or is under
// an api folder. A pass check there is not a server check.
const PAGE_EXTS = new Set(['.html', '.htm', '.vue', '.svelte', '.astro', '.erb', '.hbs', '.ejs', '.twig', '.liquid', '.cshtml', '.razor']);
const BROWSER_DIRS = new Set(['public', 'static', 'assets', 'js', 'components', 'client']);
const SERVER_NAMES = new Set(['+server', '+page.server', '+layout.server', 'route', 'middleware']);
const USE_CLIENT = /^\s*(['"])use client\1/;
// A framework calls these by their name when they are exported, so the pass check code in them runs.
const FRAMEWORK_NAMES = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'handler', 'action', 'loader', 'load', 'onRequest', 'onRequestPost', 'middleware']);
const FORM_OPEN = /<form\b/gi;
const ACTION_ATTR = /\saction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i;
const FORMACTION_ATTR = /\sformaction\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i;
const METHOD_GET = /\smethod\s*=\s*(?:"\s*|'\s*)?get\b/i;
const NOT_SUBMIT = /\btype\s*=\s*["']?(?:button|reset)\b/i;
// An action that sends the form to its own page, or that code builds: an empty one, a fragment, a query, a script or
// mail address, a template tag or an expression.
const OWN_PAGE = /^(?:$|[#?]|javascript:|\{)|<[?%]|\{[{%]|\$\{/i;
const MAILTO = /^mailto:/i; // a form sent by mail goes to no server
const ROUTE_FILE = new Set(['route', 'index', '+server', '+page.server']);
// The folders a site is served from. A form sent to '/' goes to an index file at the top of the project or of one of
// these folders above the form.
const DOCROOTS = new Set(['public', 'public_html', 'www', 'htdocs', 'html', 'web', 'webroot']);
// A route defined in server code: a post, route, all, any, api_route, add_url_rule, path or re_path call whose first
// argument is a quoted path with a slash, as in app.post('/contact', ...), @app.route('/contact') and
// path('contact/', ...). A redirect, a link or a field name in quotes is not a route. Each call reads at most 300
// characters of its path.
const ROUTE_DEF = /\b(?:post|route|Route|all|any|api_route|add_url_rule|path|re_path)\s*\(\s*(['"`])([^'"`\s]{1,300})\1/g;
// A post call on an HTTP client sends a request and defines no route: axios.post('/contact'), $.post(...).
const CLIENT_CALL = /(?:^|[^\w$])(?:axios|\$|\$http|http|https|httpx|superagent|got|ky|request|requests|session|client)\s*\.\s*$/;
const PACKAGE_DIRS = new Set(['site-packages', 'dist-packages']); // installed Python packages, not the site's code

function lineStart(text, line) {
  let i = 0;
  for (let n = 1; n < line && i !== -1; n++) i = text.indexOf('\n', i) + 1 || -1;
  return i < 0 ? text.length : i;
}

// Every file the scan would read, with the same skips, for the install marks (a layout file with the script tag has no
// action of its own, so the scan's action list alone cannot find it). A folder or a file that cannot be opened is
// skipped by the scan without a count, so it is counted here (notOpened), and the report and --fail-on see it.
// python, when given ({ files: [], notRead: 0 }), gets the Python files for the pass check, outside PACKAGE_DIRS, with
// the same limits; the ones not read are counted in python.notRead only.
function walk(base, notOpened = { folders: 0, files: 0 }, python = null) {
  const files = [];
  const stack = [''];
  while (stack.length && files.length < MAX_FILES) {
    const relDir = stack.pop();
    let entries;
    try { entries = fs.readdirSync(path.join(base, relDir), { withFileTypes: true }); } catch (e) { notOpened.folders++; continue; }
    for (const e of entries) {
      const rel = relDir ? relDir + '/' + e.name : e.name;
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name) && !SKIP_DIRS.has(rel) && !e.name.startsWith('.')) stack.push(rel); continue; }
      if (python && e.isFile() && PYTHON.has(path.extname(e.name).toLowerCase())) {
        if (rel.split('/').some((d) => PACKAGE_DIRS.has(d))) continue;
        let size = -1;
        try { size = fs.statSync(path.join(base, rel)).size; } catch (err) { size = -1; }
        if (size < 0 || size > MAX_FILE_BYTES || python.files.length >= MAX_FILES) python.notRead++;
        else python.files.push(rel);
        continue;
      }
      if (!e.isFile() || !EXTS.has(path.extname(e.name).toLowerCase()) || /\.min\.js$/i.test(e.name)) continue;
      try { if (fs.statSync(path.join(base, rel)).size > MAX_FILE_BYTES) continue; } catch (err) { notOpened.files++; continue; }
      files.push(rel);
      if (files.length >= MAX_FILES) break;
    }
  }
  // At the limit the walk stops, so a Python file in a folder it did not reach is neither read nor counted.
  if (python && files.length >= MAX_FILES) python.pastLimit = true;
  return files;
}

// text with each comment turned into spaces: the same length and the same lines, so every offset stays right. A <!-- that
// is never closed runs to the end, as in a browser. A script ends at its closing tag, and PHP code at its ?>, even in a
// comment of that code. Each stretch is read once (next keeps its last answer).
function withoutComments(text) {
  const next = reader(text).next;
  const out = [];
  let from = 0;
  let m;
  COMMENT_OPEN.lastIndex = 0;
  while ((m = COMMENT_OPEN.exec(text))) {
    const open = m[0];
    // <!--> and <!---> are whole comments
    const close = next(COMMENT_CLOSE[open], m.index + (open === '<!--' ? 2 : open.length));
    if (!close && open !== '<!--' && open !== '//') continue;
    let end = close ? close.end : text.length;
    if (open === '/*' || open === '//') {
      const tag = next(SCRIPT_OR_CODE_END, m.index);
      if (tag && tag.index < end && (text[tag.index] === '?' || text[tag.index + 1] === '/')) end = tag.index;
    }
    out.push(text.slice(from, m.index), text.slice(m.index, end).replace(/[^\r\n]/g, ' '));
    from = end;
    COMMENT_OPEN.lastIndex = end;
  }
  out.push(text.slice(from));
  return out.join('');
}

// The install marks of one file. code is its text without comments (withoutComments). kinds says how the script is
// added there: 'scriptTag', 'pinned' (the pinned install code) or, when neither is there, 'fromCode'.
function marksIn(text, code = withoutComments(text)) {
  const ids = new Set();
  const kinds = new Set();
  let script = false;
  const r = reader(code);
  const tags = tagsOf(r, SCRIPT_OPEN);
  for (const t of tags) {
    const tag = code.slice(t.index, t.end);
    if (!SCRIPT_MARK.test(tag)) continue;
    script = true;
    kinds.add('scriptTag');
    ACTION_ID.lastIndex = 0;
    let a;
    while ((a = ACTION_ID.exec(tag))) {
      const v = (a[1] !== undefined ? a[1] : a[2] !== undefined ? a[2] : a[3]).trim();
      if (v) ids.add(v);
    }
  }
  // The pinned loader. A script's text runs to its closing tag, so a <script inside it is text and each stretch is read once.
  let until = 0;
  for (const t of tags) {
    if (t.index < until) continue;
    const tag = code.slice(t.index, t.end);
    if (tag.endsWith('/>')) continue; // closed in itself (JSX)
    const close = r.next(SCRIPT_CLOSE, t.end);
    until = close ? close.index : code.length;
    const type = TYPE_ATTR.exec(tag);
    if (SRC_ATTR.test(tag) || !JS_TYPE.test((type ? (type[1] !== undefined ? type[1] : type[2] !== undefined ? type[2] : type[3]) : '').trim())) continue;
    const body = code.slice(t.end, until);
    if (!PIN_MARK.test(body)) continue;
    script = true;
    kinds.add('pinned');
    const a = PIN_ACTION.exec(body);
    if (a && a[3].trim()) ids.add(a[3].trim());
  }
  if (!script && SCRIPT_LOADER.test(code)) { script = true; kinds.add('fromCode'); }
  return { script, ids, kinds };
}

// What a file is for the pass check: 'php', 'python' or 'node' (server code it reads), 'page' or 'browser' (code that
// runs in the browser), or null (a file type it does not read for the pass check, such as a template).
function kindOf(rel, text) {
  const ext = path.extname(rel).toLowerCase();
  if (ext === '.php') return 'php';
  if (PYTHON.has(ext)) return 'python';
  if (PAGE_EXTS.has(ext)) return 'page';
  if (!NODE_EXTS.has(ext)) return null;
  const dirs = rel.toLowerCase().split('/').slice(0, -1);
  if (!SERVER_NAMES.has(routeName(rel)) && !dirs.includes('api') && dirs.some((d) => BROWSER_DIRS.has(d))) return 'browser';
  return USE_CLIENT.test(text) ? 'browser' : 'node';
}

// One pass over a file for the pass check. code is the text with each comment as spaces, and bare is code with the
// inside of each string and regular expression as spaces too (the quotes stay). Both keep every offset and every line.
// In PHP only the code between <?php (or <?=) and ?> is read, and the page around it is spaces in both. Each character
// is passed once, so the time is linear.
const LEX = { node: /[\/'"`]/g, browser: /[\/'"`]/g, python: /[#'"]/g, php: /[\/#'"`?]/g };
const PHP_OPEN = /<\?(?:php\b|=)/gi;
const REGEX_AFTER = /[(,=:[!&|?{};+\-*%<>~^]/;
const REGEX_WORDS = new Set(['return', 'typeof', 'case', 'do', 'else', 'in', 'of', 'void', 'yield', 'await', 'delete', 'throw', 'new']);
const WORD_CHAR = /[\w$]/;
function lexCode(text, lang) {
  const both = []; // comments, and the page around PHP code: spaces in code and in bare
  const inside = []; // the inside of strings and regular expressions: spaces in bare
  const n = text.length;
  const php = lang === 'php';
  const py = lang === 'python';
  const special = LEX[lang];
  const pageTo = (from) => { // the page from from up to the next <?php is spaces; the offset where the PHP code starts
    PHP_OPEN.lastIndex = from;
    const m = PHP_OPEN.exec(text);
    const to = m ? m.index + m[0].length : n;
    if (to > from) both.push([from, to]);
    return to;
  };
  let i = php ? pageTo(0) : 0;
  while (i < n) {
    special.lastIndex = i;
    const m = special.exec(text);
    if (!m) break;
    const k = m.index;
    const c = text[k];
    const d = text[k + 1];
    if (c === '?') { i = d === '>' ? pageTo(k) : k + 1; continue; }
    if ((c === '/' && d === '/') || (c === '#' && !(php && d === '['))) { // a line comment; in PHP it ends at ?> too
      let e = text.indexOf('\n', k);
      if (e < 0) e = n;
      if (php) { const q = text.slice(k, e).indexOf('?>'); if (q >= 0) e = k + q; }
      both.push([k, e]);
      i = e;
      continue;
    }
    if (c === '#') { i = k + 1; continue; } // a PHP attribute, #[...]
    if (c === '/' && d === '*') {
      const e = text.indexOf('*/', k + 2);
      both.push([k, e < 0 ? n : e + 2]);
      i = e < 0 ? n : e + 2;
      continue;
    }
    if (c === '/') { // a regular expression or a division; PHP has no regular expression literal
      i = php || !regexCanStart(text, k) ? k + 1 : regexEnd(text, k, inside);
      continue;
    }
    // A string with c as its quote. Python's triple quotes, template literals and PHP strings run over lines; a string
    // that is not closed ends at its line end, or at the end for those.
    const close = py && d === c && text[k + 2] === c ? c + c + c : c;
    const lines = close.length === 3 || c === '`' || php;
    let j = k + close.length;
    while (j < n && !(text[j] === c && text.startsWith(close, j)) && (lines || text[j] !== '\n')) j += text[j] === '\\' ? 2 : 1;
    j = Math.min(j, n);
    inside.push([k + close.length, j]);
    i = j < n && text[j] === c ? j + close.length : j;
  }
  return { code: blankOut(text, both), bare: blankOut(text, both.concat(inside).sort((x, y) => x[0] - y[0])) };
}
// Whether a / at k starts a regular expression: at the start, after an operator or an opening bracket, or after a word
// such as return. After a name, a number or a closing bracket it is a division.
function regexCanStart(text, k) {
  let p = k - 1;
  while (p >= 0 && /\s/.test(text[p])) p--;
  if (p < 0) return true;
  if (!WORD_CHAR.test(text[p])) return REGEX_AFTER.test(text[p]);
  let w = p;
  while (w > 0 && p - w < 7 && WORD_CHAR.test(text[w - 1])) w--;
  return !(w > 0 && WORD_CHAR.test(text[w - 1])) && REGEX_WORDS.has(text.slice(w, p + 1));
}
// A regular expression that starts at k: its inside goes in inside, and the offset after it comes back. One that is not
// closed on its line ends at the line end.
function regexEnd(text, k, inside) {
  let j = k + 1;
  let cls = false;
  for (; j < text.length && text[j] !== '\n'; j++) {
    const ch = text[j];
    if (ch === '\\') j++;
    else if (ch === '[') cls = true;
    else if (ch === ']') cls = false;
    else if (ch === '/' && !cls) break;
  }
  j = Math.min(j, text.length);
  inside.push([k + 1, j]);
  return j < text.length && text[j] === '/' ? j + 1 : j;
}
function blankOut(text, ranges) {
  const out = [];
  let at = 0;
  for (const [a, b] of ranges) {
    if (b <= a || a < at) continue;
    out.push(text.slice(at, a), text.slice(a, b).replace(/[^\r\n]/g, ' '));
    at = b;
  }
  out.push(text.slice(at));
  return out.join('');
}

// The bracket pairs of code: pair[i] is the offset of the bracket that closes or opens the one at i, or -1. A closer with
// no opener near the top of the stack is passed over, so a file of unmatched brackets stays linear.
function pairsOf(s) {
  const pair = new Int32Array(s.length).fill(-1);
  const stack = [];
  const re = /[()[\]{}]/g;
  let m;
  while ((m = re.exec(s))) {
    const c = m[0];
    if (c === '(' || c === '[' || c === '{') { stack.push(m.index); continue; }
    const want = c === ')' ? '(' : c === ']' ? '[' : '{';
    let j = stack.length - 1;
    while (j > 0 && stack.length - j < 8 && s[stack[j]] !== want) j--;
    if (j < 0 || s[stack[j]] !== want) continue;
    pair[stack[j]] = m.index;
    pair[m.index] = stack[j];
    stack.length = j;
  }
  return pair;
}

// The named functions of Node.js and PHP code (bare, with pair): function name(...) {, const name = (...) => ..., a
// method name(...) {. Each has its name's offset (nameAt), its start and the offsets of its body. entry: a framework
// calls it by its exported name, so the code in it runs. Each pattern starts on a word or a sign, so none backtracks.
const FN_DEF = /\bfunction\b\s*(?:\*\s*)?([A-Za-z_$][\w$]*)\s*\(/g;
const FN_VAR = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;\n]{0,200})?=\s*(?:async\b\s*)?(?:function\b\s*(?:\*\s*)?(?:[\w$]+\s*)?\(|\(|[A-Za-z_$][\w$]*\s*=>)/g;
const FN_METHOD = /(?:^|[;{},])[ \t]*(?:(?:async|static|public|private|protected)[ \t]+){0,3}(?:\*[ \t]*)?([A-Za-z_$][\w$]*)[ \t]*\(/gm;
const NOT_NAMES = new Set(['if', 'for', 'while', 'switch', 'catch', 'function', 'return', 'with', 'typeof', 'await', 'new', 'else', 'do', 'super', 'import', 'require', 'async']);
const EXPORTED = /(?:\bexport\s+(default\s+)?|\bmodule\.exports\s*=\s*|\bexports\.[\w$]+\s*=\s*)(?:async\s+)?$/;
function jsFunctions(bare, pair, lang) {
  const fns = [];
  const seen = new Set();
  const skip = (k) => { while (k < bare.length && /\s/.test(bare[k])) k++; return k; };
  // The body after parameters that end at k: a block, or with arrow a block or an expression after =>. null if none.
  const bodyAt = (k, arrow) => {
    k = skip(k);
    if (bare[k] === ':') { // a TypeScript return type
      const stop = Math.min(bare.length, k + 200);
      for (k++; k < stop && bare[k] !== '{' && bare[k] !== ';' && !bare.startsWith('=>', k);) k++;
    }
    if (arrow) {
      if (!bare.startsWith('=>', k)) return null;
      k = skip(k + 2);
      if (bare[k] !== '{') return [k, expressionEnd(bare, pair, k)];
    }
    return bare[k] === '{' ? [k, pair[k] >= 0 ? pair[k] + 1 : bare.length] : null;
  };
  const add = (name, nameAt, start, body) => {
    if (!body || NOT_NAMES.has(name) || seen.has(body[0])) return;
    seen.add(body[0]);
    const ex = EXPORTED.exec(bare.slice(Math.max(0, start - 40), start));
    const entry = !HELPERS.includes(name) && !!ex && (!!ex[1] || !/^export\s/.test(ex[0]) || FRAMEWORK_NAMES.has(name));
    fns.push({ name, nameAt, start, bodyStart: body[0], end: body[1], entry });
  };
  if (lang !== 'php') {
    for (const m of bare.matchAll(FN_VAR)) {
      const end = m.index + m[0].length;
      const nameAt = m.index + m[0].indexOf(m[1], 3);
      if (m[0].endsWith('=>')) add(m[1], nameAt, m.index, bodyAt(end - 2, true));
      else if (pair[end - 1] >= 0) add(m[1], nameAt, m.index, bodyAt(pair[end - 1] + 1, !/\bfunction\b/.test(m[0].slice(m[0].indexOf('=')))));
    }
  }
  for (const m of bare.matchAll(FN_DEF)) {
    const paren = m.index + m[0].length - 1;
    if (pair[paren] >= 0) add(m[1], m.index + m[0].indexOf(m[1], 8), m.index, bodyAt(pair[paren] + 1, false));
  }
  if (lang !== 'php') {
    for (const m of bare.matchAll(FN_METHOD)) {
      const paren = m.index + m[0].length - 1;
      const nameAt = m.index + m[0].lastIndexOf(m[1]);
      if (pair[paren] >= 0) add(m[1], nameAt, nameAt, bodyAt(pair[paren] + 1, false));
    }
  }
  return fns.sort((a, b) => a.start - b.start);
}
// Where an arrow function's expression body that starts at k ends: at a ; or , or a closing bracket of its own level, or
// at a line that starts a new statement at the left edge. It reads at most 2,000 characters.
function expressionEnd(bare, pair, k) {
  const stop = Math.min(bare.length, k + 2000);
  for (let j = k; j < stop; j++) {
    const ch = bare[j];
    if ((ch === '(' || ch === '[' || ch === '{') && pair[j] > j) { j = pair[j]; continue; }
    if (ch === ';' || ch === ',' || ch === ')' || ch === ']' || ch === '}') return j;
    if (ch === '\n' && j + 1 < bare.length && /\S/.test(bare[j + 1])) return j + 1;
  }
  return stop;
}
// The named functions of Python code (bare): each runs from its def line to the next line outside brackets that is not
// indented under it. entry: a decorator registers it (a view or a route), so the code in it runs.
const PY_DEF = /^([ \t]*)(?:async[ \t]+)?def[ \t]+([A-Za-z_]\w*)[ \t]*\(/;
function pyFunctions(bare) {
  const fns = [];
  const open = [];
  let depth = 0;
  let decorated = false;
  for (let s = 0; s < bare.length;) {
    let e = bare.indexOf('\n', s);
    if (e < 0) e = bare.length;
    const line = bare.slice(s, e);
    const lead = line.search(/\S/);
    if (depth === 0 && lead >= 0) {
      while (open.length && lead <= open[open.length - 1].indent) open.pop().end = s;
      const d = PY_DEF.exec(line);
      if (d) {
        const f = { name: d[2], nameAt: s + d[0].lastIndexOf(d[2]), start: s, bodyStart: s + d[0].length, end: bare.length, indent: lead, entry: decorated && !HELPERS.includes(d[2]) };
        fns.push(f);
        open.push(f);
      }
      decorated = line[lead] === '@';
    }
    for (const b of line.matchAll(/[()[\]{}]/g)) depth = '([{'.includes(b[0]) ? depth + 1 : Math.max(0, depth - 1);
    s = e + 1;
  }
  return fns;
}
// For each offset in points, in order, the innermost function in fns (in order of start) whose body holds it, or null.
function holdersOf(fns, points) {
  const out = [];
  const stack = [];
  let f = 0;
  for (const k of points) {
    for (; f < fns.length && fns[f].bodyStart <= k; f++) {
      while (stack.length && stack[stack.length - 1].end <= fns[f].bodyStart) stack.pop();
      stack.push(fns[f]);
    }
    while (stack.length && stack[stack.length - 1].end <= k) stack.pop();
    out.push(stack.length ? stack[stack.length - 1] : null);
  }
  return out;
}
// Whether the sorted offsets hold one from a up to b.
function within(sorted, a, b) {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (sorted[mid] < a) lo = mid + 1; else hi = mid; }
  return lo < sorted.length && sorted[lo] < b;
}
// The names a route call passes at its own level (its handler and middleware): app.post('/x', auth, handler) gives
// auth and handler, path('x/', views.join) gives views and join. A function written inside the call is passed over.
function argNames(bare, pair, from, to) {
  const stop = Math.min(to, from + 5000);
  const level = [];
  let at = from;
  for (let j = from; j < stop; j++) {
    const ch = bare[j];
    if ((ch === '(' || ch === '[' || ch === '{') && pair[j] > j) { level.push(bare.slice(at, j)); j = pair[j]; at = j + 1; }
  }
  level.push(bare.slice(at, Math.max(at, stop)));
  return level.join(' ').match(NAME) || [];
}
const NAME = /[A-Za-z_$][\w$]*/g;
const QUOTED_NAME = /(['"])([A-Za-z_]\w*)\1/g;

// What one server file does with the pass check. hasCode: both parts are there as code. sites: where the pass check runs,
// which is code outside a named function, code in a function its framework calls, and each call of a function that
// holds it (AI Install's two functions from any file, any other name in this file only), with name for a call.
// holders: the named functions that hold the code; used: those called or named in this file. routes: the routes it
// defines, each from its call to the end of its handler (for a Python decorator, the function under it), with the
// names it passes. fns: the named functions, for those names.
function passInfo(file, text, kind) {
  const { code, bare } = lexCode(text, kind);
  const isCode = (k) => bare[k] === code[k];
  const header = [];
  for (const m of code.matchAll(PASS_HEADER)) if (isCode(m.index)) header.push(m.index);
  let hasCode = false;
  if (header.length) for (const m of code.matchAll(PASS_KEY)) if (isCode(m.index)) { hasCode = true; break; }
  const pair = pairsOf(bare);
  const fns = kind === 'python' ? pyFunctions(bare) : jsFunctions(bare, pair, kind);
  const byName = new Map(); // name -> its functions, in order of start
  for (const f of fns) { const list = byName.get(f.name); if (list) list.push(f); else byName.set(f.name, [f]); }
  // Whether at is in a function named name: the last one of that name that starts at or before at. A function nested in
  // another of the same name is read as the inner one only.
  const inOwn = (name, at) => {
    const list = byName.get(name);
    if (!list) return false;
    let lo = 0;
    let hi = list.length;
    while (lo < hi) { const mid = (lo + hi) >> 1; if (list[mid].start <= at) lo = mid + 1; else hi = mid; }
    return lo > 0 && at < list[lo - 1].end;
  };
  const sites = [];
  const holders = new Set();
  if (hasCode) holdersOf(fns, header).forEach((f, x) => { if (!f || f.entry) sites.push({ at: header[x], name: null }); else holders.add(f.name); });
  // One pass over the names in the code. A name of AI Install's two functions or of a function that holds the code,
  // followed by (, outside its own function, is a call: a site. Another function that holds the code is in use when
  // this file names it at all (a handler, an export) or, in PHP, names it in quotes (a callback). AI Install's two
  // functions are in use only where they are called.
  const used = new Set();
  const watch = new Set(HELPERS.concat([...holders]));
  for (const m of bare.matchAll(NAME)) {
    const name = m[0];
    const at = m.index;
    if (!watch.has(name) || (at > 0 && WORD_CHAR.test(bare[at - 1])) || inOwn(name, at)) continue;
    let k = at + name.length;
    while (k < bare.length && (bare[k] === ' ' || bare[k] === '\t' || bare[k] === '\n' || bare[k] === '\r')) k++;
    if (bare[k] === '(') { sites.push({ at, name }); used.add(name); } else if (holders.has(name) && !HELPERS.includes(name)) used.add(name);
  }
  if (kind === 'php' && holders.size) for (const m of code.matchAll(QUOTED_NAME)) if (holders.has(m[2]) && !HELPERS.includes(m[2])) used.add(m[2]);
  const routes = [];
  for (const m of code.matchAll(ROUTE_DEF)) {
    if (!m[2].includes('/') || !isCode(m.index) || CLIENT_CALL.test(bare.slice(Math.max(0, m.index - 30), m.index))) continue;
    const paren = m.index + m[0].indexOf('(');
    let start = m.index;
    // A route call that is never closed has no handler to read.
    let end = pair[paren] >= 0 ? pair[paren] + 1 : paren + 1;
    let args = pair[paren] >= 0 ? argNames(bare, pair, paren + 1, end - 1) : [];
    if (kind === 'python' && /^[ \t]*@/.test(bare.slice(bare.lastIndexOf('\n', m.index) + 1, m.index + 1))) {
      let lo = 0;
      let hi = fns.length;
      while (lo < hi) { const mid = (lo + hi) >> 1; if (fns[mid].start <= m.index) lo = mid + 1; else hi = mid; }
      if (lo < fns.length) { start = fns[lo].start; end = fns[lo].end; } // the function under the decorator
      args = [];
    }
    routes.push({ parts: m[2].split(/[?#]/)[0].toLowerCase().split('/').filter(Boolean), post: /^post/i.test(m[0]), start, end, args });
  }
  return { file, kind, hasCode, sites, holders: [...holders], used, routes,
    fns: routes.length ? fns.map((f) => ({ name: f.name, bodyStart: f.bodyStart, end: f.end })) : [] };
}

// Whether code in the browser sets the server key header: in a script file, or in the scripts of a page.
function sendsKey(kind, text, code) {
  if (!/x-bb-server-key/i.test(text)) return false;
  if (kind === 'browser') {
    const lexed = lexCode(text, kind);
    for (const m of lexed.code.matchAll(HEADER_SENT)) if (lexed.bare[m.index] === lexed.code[m.index]) return true;
    return false;
  }
  const r = reader(code);
  let until = 0;
  for (const t of tagsOf(r, SCRIPT_OPEN)) {
    if (t.index < until) continue;
    const close = r.next(SCRIPT_CLOSE, t.end);
    until = close ? close.index : code.length;
    if (code.slice(t.end, until).search(HEADER_SENT) >= 0) return true;
  }
  return false;
}

// The name of a server file without its extension and a .get/.post method part: route.ts gives route, and
// contact.post.ts gives contact.
const routeName = (rel) => path.posix.basename(rel).toLowerCase().replace(/\.[^.]*$/, '').replace(/\.(?:get|post|put|patch|delete)$/, '');
// The route a server file answers, as lowercase parts: app/api/contact/route.ts and server/api/contact.post.ts give
// [.., 'api', 'contact'].
function serverRoute(rel) {
  const parts = rel.toLowerCase().split('/');
  parts.pop();
  const last = routeName(rel);
  if (!ROUTE_FILE.has(last)) parts.push(last);
  return parts;
}
const endsWith = (parts, tail) => tail.length > 0 && tail.length <= parts.length && tail.every((p, i) => parts[parts.length - tail.length + i] === p);
// Where a form is sent, from its action, or from its first submit button's formaction when it has one: null for its own
// page, else { nowhere } (mail, or an address that cannot be read), { root } (the first page), or { parts, absolute }.
// parts is the path as lowercase parts, a relative path read from the form's folder. get: the form says method="get",
// so a post route does not receive it. A backslash is read as a slash, as a browser does, and a full address is read
// by its path only.
function targetOf(block, file) {
  const r = reader(block);
  const t = tagsOf(r, FORM_OPEN)[0];
  const tag = t ? block.slice(t.index, t.end) : '';
  let a = ACTION_ATTR.exec(tag);
  for (const b of tagsOf(r, BUTTON_OR_INPUT)) {
    const button = block.slice(b.index, b.end);
    if (/^<input/i.test(button) ? !SUBMIT_TYPE.test(button.slice(6)) : NOT_SUBMIT.test(button)) continue;
    a = FORMACTION_ATTR.exec(button) || a;
    break;
  }
  const value = a ? (a[1] !== undefined ? a[1] : a[2] !== undefined ? a[2] : a[3]).trim().replace(/\\/g, '/') : '';
  if (OWN_PAGE.test(value)) return null;
  if (MAILTO.test(value)) return { nowhere: true };
  let p = value.split(/[?#]/)[0];
  if (/^(?:https?:)?\/\//i.test(value)) {
    try { p = new URL(value, 'http://page.invalid/').pathname; } catch (e) { return { nowhere: true }; }
  }
  const absolute = p.startsWith('/');
  const parts = path.posix.normalize('/' + (absolute ? p : path.posix.join(path.posix.dirname(file), p))).toLowerCase().split('/').filter(Boolean);
  const get = METHOD_GET.test(tag);
  if (!parts.length) return { root: true, get };
  return { parts, absolute, get };
}

// The code of one action: a form from its opening tag to </form>, or the one button tag the scan listed. checkRepo asks
// the scan for each action's own offsets (at), so two forms on one line are told apart and no line is counted twice;
// the line search below is kept for an action list made without them.
function blockOf(text, action) {
  if (Array.isArray(action.at)) return text.slice(action.at[0], action.at[1]);
  const from = lineStart(text, action.line);
  if (action.submissionType === 'form') {
    const open = text.slice(from).search(/<form\b/i);
    if (open < 0) return '';
    const start = from + open;
    const end = text.slice(start).search(/<\/form\s*>/i);
    return end < 0 ? text.slice(start) : text.slice(start, start + end);
  }
  const lineEnd = text.indexOf('\n', from);
  const re = /<button\b[^>]*>([\s\S]*?)<\/button>/gi;
  re.lastIndex = from;
  let m; let first = '';
  while ((m = re.exec(text)) && (lineEnd < 0 || m.index < lineEnd)) {
    if (!first) first = m[0];
    const label = m[1].replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
    if (action.buttonName && label === action.buttonName) return m[0];
  }
  return first;
}

function buttonIds(block) {
  const ids = [];
  for (const t of tagsOf(reader(block), BUTTON_OR_INPUT)) {
    const tag = block.slice(t.index, t.end);
    if (/^<input/i.test(tag) && !SUBMIT_TYPE.test(tag.slice(6))) continue;
    const id = ID_ATTR.exec(tag);
    if (id) {
      const v = (id[1] !== undefined ? id[1] : id[2] !== undefined ? id[2] : id[3]).trim();
      if (v) ids.push(v);
    }
  }
  return ids;
}

/* WHICH FILES SHARE A PAGE. An install mark protects an action only when both are on one page. The code shows that in three ways:
     - one file names the other: an include, an import, a template or the address of a script (LOADS);
     - a layout stands above the file by the place its framework gives it (framesOf);
     - the app's own page draws the file (framesOf).
   Everything else is not known, and a page that only links to another one (href) is not a way.
   No pattern goes back over what it has read, so the time grows with the size of the code. */
const CODE_NAME = String.raw`(['"\`])((?:\.{1,2}\/|\/|@\/|~\/|\$lib\/|src\/)[^'"\`\r\n]{1,200})`;
// import A, { B as C } from '...' and export { B as C } from '...': the word, what stands between, the file.
const FROM = new RegExp(String.raw`\b(import|export)\b((?:(?!\b(?:import|export)\b)[\w$\s{},*]){0,1000}?)\bfrom\s{0,5}` + CODE_NAME, 'g');
const EXPORT_LIST = /\bexport\s{0,5}\{([^{}]{0,2000})\}(?!\s{0,5}from\b)/g;
const EXPORT_DEFAULT = /\bexport\s{1,5}default\s{1,5}([\w$]{1,100})[ \t]*(?:;|$)/gm;
const EXPORT_GROUP = /\bexport\s{1,5}(?:default|const\s{1,5}[\w$]{1,100}\s{0,5}=)\s{0,5}[[{]([^[\]{}]{0,2000})[\]}]/g;
const MARKUP = /(?:^|[^\w$.])<[A-Za-z]/;
const LOADS = [
  new RegExp(String.raw`\b(?:import|require)\s{0,5}\(?\s{0,5}` + CODE_NAME, 'g'),
  new RegExp(String.raw`\btemplateUrl\s{0,5}:\s{0,5}` + CODE_NAME, 'g'),
  /<script\b[^<>]{0,300}?\ssrc\s*=\s*(["']?)([^"'\s<>]{1,200})/gi,
  /<%[-=]?\s{0,5}(?:await\s{1,5})?(?:include|render|partial|layout)\b\s{0,5}\(?\s{0,5}(?:(?:partial|template|layout|file)\s{0,5}(?::|=>)\s{0,5})?(['"])([^'"\r\n]{1,200})/g,
  /\{%-?\s{0,5}(?:include|include_relative|extends|render|section|embed|layout|import|from)\s{1,5}(['"]?)([^'"\s%}]{1,200})/g,
  /\{\{~?#?>\s{0,5}(['"]?)([\w./-]{1,200})/g,
  /<partial\b[^<>]{0,100}?\sname\s*=\s*(["'])([^"'<>]{1,200})/gi,
  /\b(?:Layout\s{0,5}=|(?:Render)?Partial(?:Async)?\s{0,5}\()\s{0,5}(")([^"\r\n]{1,200})/g,
  /^---\r?\n(?:[^\r\n]{0,300}\r?\n){0,30}?layout:[ \t]{0,5}(['"]?)([\w./-]{1,200})/g
];
const BLADE = /@(?:include|includeIf|includeFirst|extends|component|each)\s{0,5}\(\s{0,5}\[?\s{0,5}(['"])([\w.:\/-]{1,200})\1/g;
const BLADE_TAG = /<x-([\w.:-]{1,100})/g;
const PHP_LOAD = /\b(?:include|require)(?:_once)?\b([^;?\r\n]{1,200})/g;
const PHP_NAME = /(['"])([^'"\r\n]{1,200}\.(?:php|phtml|html?|inc))\1/g;
const WP_FRAME = /\bget_(header|footer|sidebar)\s{0,5}\(\s{0,5}(?:(['"])([\w-]{1,100})\2)?/g;
const WP_PART = /\bget_template_part\s{0,5}\(\s{0,5}(['"])([\w./-]{1,200})\1(?:\s{0,5},\s{0,5}(['"])([\w-]{1,100})\3)?/g;
const KNOWN_EXT = /(?:\.(?:blade|html))?\.(?:html?|svelte|vue|jsx?|tsx?|mjs|cjs|php|erb|hbs|ejs|twig|liquid|cshtml|razor|astro)$/;
const COMPONENT_EXTS = new Set(['.jsx', '.tsx', '.js', '.ts', '.mjs', '.vue', '.svelte']);
const SCRIPT_EXT = '(?:jsx?|tsx?)';
// A layout, by its name: its page is the page of every file it frames, also when it holds a form of its own (a search field).
const FRAME_NAME = /layout|header|footer|^_?(?:head|base|master|theme|app|document|scripts?)\b/i;
const WHOLE_PAGE = /<html\b|<!doctype\b/i;
const TEST_FILE = /(?:^|\/)__(?:tests|mocks|stories)__\/|\.(?:test|spec|stories|story|cy|e2e)\.[a-z]+$/i; // it shows nothing to a visitor
const MAX_LOADS = 500; // names read in one file
const MAX_LINKS = 400000; // names looked up and files found in all files together
const MAX_SAME = 50; // files of one name; with more, the name says nothing
const MAX_UP = 50; // folders above a file in which its layout is looked for
const MAX_STEPS = 2000000; // files looked at while the pages are put together; past it, nothing more is known

// A path without its ending, an underscore before its last part, and a last part "index": one key for every way to name a file.
const keyOf = (rel) => rel.toLowerCase().replace(KNOWN_EXT, '').replace(/(^|\/)_([^/]*)$/, '$1$2').replace(/(^|\/)index$/, '') || 'index';
const kindOfFrame = (rel) => (/layout/i.test(rel) ? 'layout' : (FRAME_NAME.exec(path.posix.basename(rel)) || [''])[0].toLowerCase());
const isFrame = (rel) => FRAME_NAME.test(path.posix.basename(rel)) || /(?:^|\/)_?layouts?\/[^/]*$/i.test(rel);

// { onPageOf, shownBy }: which files are known to be on one page. hasAction(file) says whether a file holds an action.
function pagesOf(files, codeOf, hasAction) {
  const all = new Set(files);
  const byKey = new Map(); // whole key -> files
  const byLast = new Map(); // last part of the key -> files
  const push = (map, k, v) => { const list = map.get(k); if (list) list.push(v); else map.set(k, [v]); };
  for (const rel of files) { const k = keyOf(rel); push(byKey, k, rel); push(byLast, k.slice(k.lastIndexOf('/') + 1), rel); }
  const found = new Map();
  // The files a name means, seen from the folder of the file that names it: one beside it, else the nearest one whose path ends
  // with the name. Two that are equally near say nothing.
  const find = (rel, name) => {
    const dir = path.posix.dirname(rel);
    const memo = dir + '\0' + name;
    if (found.has(memo)) return found.get(memo);
    let out = [];
    const n = name.split(/[?#]/)[0];
    if (n && !/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(n)) {
      const beside = path.posix.join(n.startsWith('/') ? '.' : dir, n.replace(/^\/+/, ''));
      out = all.has(beside) ? [beside] : byKey.get(keyOf(beside)) || [];
      if (out.length > MAX_SAME) out = [];
      if (!out.length && !/^\.{1,2}\//.test(n)) {
        const tail = keyOf(n.replace(/^(?:[@~$]\w*\/|\/)+/, ''));
        const list = (byLast.get(tail.slice(tail.lastIndexOf('/') + 1)) || []);
        const near = (x) => { const a = x.split('/'); const b = dir.split('/'); let i = 0; while (i < a.length && a[i] === b[i]) i++; return i; };
        const hits = list.length > MAX_SAME ? [] : list.filter((x) => keyOf(x) === tail || keyOf(x).endsWith('/' + tail));
        const best = Math.max(-1, ...hits.map(near));
        const top = hits.filter((x) => near(x) === best);
        if (new Set(top.map(keyOf)).size === 1) out = top;
      }
    }
    found.set(memo, out);
    return out;
  };
  // What a script passes on under a name: import { A } from './components' means the file that A comes from, not every file that
  // components/index.js names. given: name -> [file as written there, the name in it]; all: the files of export *.
  const passes = new Map();
  const isScript = (rel) => /\.(?:jsx?|tsx?|mjs|cjs)$/i.test(rel);
  const list = (text) => text.split(',').map((x) => /^\s*(?:type\s+)?([\w$]+|\*)(?:\s+as\s+([\w$]+))?\s*$/.exec(x)).filter(Boolean).map((m) => [m[1], m[2] || m[1]]);
  const clause = (text) => {
    const braces = /\{([^{}]*)\}/.exec(text);
    const rest = list(braces ? text.replace(braces[0], '') : text);
    return [...rest.map(([a, b]) => (a === '*' ? ['*', b] : ['default', b])), ...(braces ? list(braces[1]) : [])];
  };
  const passedOn = (rel) => {
    if (passes.has(rel)) return passes.get(rel);
    const out = { given: new Map(), all: [], only: false };
    passes.set(rel, out);
    if (!isScript(rel)) return out;
    const code = codeOf(rel);
    const local = new Map();
    let exportsFrom = false;
    for (const m of code.matchAll(FROM)) {
      if (m[1] === 'import') { for (const [there, here] of clause(m[2])) local.set(here, [m[4], there]); continue; }
      exportsFrom = true;
      if (/^\s*\*\s*$/.test(m[2])) { if (out.all.length < MAX_LOADS) out.all.push(m[4]); }
      else for (const [there, here] of m[2].includes('{') ? list(m[2].replace(/[{}]/g, ' ')) : clause(m[2])) out.given.set(here, [m[4], there]);
    }
    for (const m of code.matchAll(EXPORT_LIST)) for (const [here, as] of list(m[1])) if (local.has(here)) out.given.set(as, local.get(here));
    for (const m of code.matchAll(EXPORT_DEFAULT)) if (local.has(m[1])) out.given.set('default', local.get(m[1]));
    // export default { A, B }: every name in it was brought in from another file.
    const group = [...code.matchAll(EXPORT_GROUP)].map((m) => m[1].split(',').map((x) => x.trim()).filter(Boolean));
    const grouped = group.some((g) => g.length > 0 && g.every((x) => local.has((/^(?:[\w$'"-]+\s*:\s*)?([\w$]+)$/.exec(x) || [])[1])));
    // A file that draws nothing and only passes names on is not on a page by itself, and neither is every file it names.
    out.only = !MARKUP.test(code) && (exportsFrom || grouped || /(?:^|\/)index\.\w+$/i.test(rel));
    return out;
  };
  let links = 0;
  const came = new Map();
  const cameFrom = (rel, what, deep = 0) => {
    const memo = rel + '\0' + what;
    if (came.has(memo)) return came.get(memo);
    if (deep > 5 || links++ >= MAX_LINKS) return [];
    came.set(memo, []); // two files that pass a name to each other
    const p = passedOn(rel);
    let out = [rel];
    if (p.given.has(what)) {
      const [file, there] = p.given.get(what);
      out = find(rel, file).flatMap((x) => cameFrom(x, there, deep + 1));
    } else if (p.all.length) {
      links += p.all.length;
      const named = p.all.flatMap((file) => find(rel, file)).filter((x) => keyOf(x).split('/').pop() === what.toLowerCase() || passedOn(x).given.has(what));
      if (named.length) out = named.slice(0, MAX_SAME).flatMap((x) => cameFrom(x, what, deep + 1));
    }
    came.set(memo, [...new Set(out)]);
    return came.get(memo);
  };
  const loads = new Map(); // file -> the files it names
  const loadedBy = new Map();
  for (const rel of files) {
    const code = codeOf(rel);
    const names = new Set();
    const name = (v) => { if (names.size < MAX_LOADS && links++ < MAX_LINKS) names.add(v); };
    for (const re of LOADS) for (const m of code.matchAll(re)) name(m[2]);
    if (/\.php$/i.test(rel)) {
      for (const m of code.matchAll(PHP_LOAD)) for (const q of m[1].matchAll(PHP_NAME)) name(q[2].replace(/^\//, ''));
      for (const m of code.matchAll(BLADE)) name(m[2].replace(/^.*::/, '').replace(/\./g, '/'));
      for (const m of code.matchAll(BLADE_TAG)) {
        const x = m[1].replace(/^.*:/, '').replace(/\./g, '/');
        name('components/' + x);
        if (x.endsWith('-layout')) name('layouts/' + x.slice(0, -7));
      }
      for (const m of code.matchAll(WP_FRAME)) name(m[3] && find(rel, `${m[1]}-${m[3]}.php`).length ? `${m[1]}-${m[3]}.php` : m[1] + '.php');
      for (const m of code.matchAll(WP_PART)) name(m[4] && find(rel, `${m[2]}-${m[4]}.php`).length ? `${m[2]}-${m[4]}.php` : m[2] + '.php');
    }
    const to = new Set();
    const add = (list) => { for (const x of list) if (x !== rel && !to.has(x) && links++ < MAX_LINKS) to.add(x); };
    const asked = new Set();
    if (!passedOn(rel).only && !TEST_FILE.test(rel)) {
      for (const v of names) add(find(rel, v));
      for (const m of code.matchAll(FROM)) {
        if (m[1] !== 'import' || /^\s*type\s/.test(m[2]) || links++ >= MAX_LINKS) continue;
        for (const x of find(rel, m[4])) for (const [there] of clause(m[2])) {
          const ask = x + '\0' + there;
          if (asked.has(ask) || links++ >= MAX_LINKS) continue;
          asked.add(ask);
          add(cameFrom(x, there));
        }
      }
    }
    loads.set(rel, to);
    for (const x of to) push(loadedBy, x, rel);
  }
  // Template layouts by their place: the folder they stand for -> the layout files with a usual name.
  const layoutAt = new Map();
  for (const rel of files) {
    if (COMPONENT_EXTS.has(path.extname(rel).toLowerCase())) continue;
    const m = /^(?:(.*?)\/)?(?:(?:_?layouts?|shared)\/_?(?:base|application|main|default|app|layout|theme|master)|_?layout)$/.exec(rel.toLowerCase().replace(KNOWN_EXT, ''));
    if (m) push(layoutAt, m[1] || '', rel);
  }
  const svelteLayouts = new Map(); // folder with its slash -> its +layout.svelte or +layout@name.svelte
  for (const rel of files) { const m = /^(.*\/)?\+layout(?:@[^./]*)?\.svelte$/.exec(rel); if (m) svelteLayouts.set(m[1] || '', rel); }
  const framesOf = (rel) => {
    const code = codeOf(rel);
    if (WHOLE_PAGE.test(code)) return [];
    const ext = path.extname(rel).toLowerCase();
    const parts = rel.split('/').slice(0, -1);
    const up = parts.slice(-MAX_UP).map((_, i) => parts.slice(0, parts.length - i).join('/') + '/').concat(parts.length < MAX_UP ? '' : []);
    const out = [];
    const take = (p) => { if (all.has(p) && p !== rel) out.push(p); };
    const nearest = (names) => { for (const d of up) { const hit = names.map((n) => d + n).filter((p) => all.has(p) && p !== rel); if (hit.length) { out.push(hit[0]); return; } } };
    if (COMPONENT_EXTS.has(ext) || /\.component\.html?$/i.test(rel)) {
      if (/^\+/.test(path.posix.basename(rel))) {
        // +page@(app).svelte stands under the layouts from (app) up, +page@.svelte only under the first one. A layout can say the same.
        const after = (f, i) => {
          const away = /@([^.]*)\./.exec(path.posix.basename(f));
          return away ? up.findIndex((d, k) => k >= i && d.slice(0, -1).split('/').pop() === (away[1] || 'routes')) : i;
        };
        for (let i = after(rel, 0); i >= 0 && i < up.length;) {
          const l = svelteLayouts.get(up[i]);
          if (l && l !== rel) out.push(l);
          i = l && l !== rel ? after(l, i + 1) : i + 1;
        }
      }
      if (parts.includes('app')) for (const d of up) for (const e of ['tsx', 'jsx', 'js', 'ts']) take(`${d}layout.${e}`);
      if (parts.includes('pages')) { const d = parts.slice(0, parts.lastIndexOf('pages') + 1).join('/'); for (const n of ['_app', '_document']) for (const e of ['tsx', 'jsx', 'js', 'ts']) take(`${d}/${n}.${e}`); }
      if (ext === '.vue') { nearest(['app.vue']); nearest(['layouts/default.vue']); }
      nearest(ext === '.svelte' ? ['src/app.html', 'app.html', 'index.html'] : ['index.html', 'public/index.html', 'src/index.html']);
    } else if (![...loads.get(rel)].some((x) => isFrame(x) && layoutFile(x))) {
      for (const d of up) { const list = layoutAt.get(d.slice(0, -1).toLowerCase()); if (list && !list.includes(rel)) { if (list.length === 1) out.push(list[0]); return out; } }
    }
    return out;
  };
  const whole = new Map();
  const layoutFile = (x) => { if (!whole.has(x)) whole.set(x, /layout/i.test(x) || WHOLE_PAGE.test(codeOf(x))); return whole.get(x); };
  const framed = new Map(); // layout or app page -> the files it frames by their place
  const framesFor = new Map();
  for (const rel of files) { framesFor.set(rel, [...new Set(framesOf(rel))]); for (const l of framesFor.get(rel)) push(framed, l, rel); }
  let steps = 0;
  const more = () => steps++ < MAX_STEPS;
  // Every file that loads this one, directly or through others.
  const above = (file) => {
    const out = new Set();
    const todo = [file];
    while (todo.length) for (const p of loadedBy.get(todo.pop()) || []) if (!out.has(p) && more()) { out.add(p); todo.push(p); }
    return out;
  };
  // What a file loads, put into into. Never a file that itself loads the start: a login page that takes one function from the
  // app file does not show the app, and with it every other page.
  const down = (file, into) => {
    const up = above(file);
    const seen = new Set();
    const todo = [file];
    while (todo.length && more()) {
      const x = todo.pop();
      if (seen.has(x)) continue;
      seen.add(x);
      into.add(x);
      for (const y of loads.get(x) || []) if (!seen.has(y) && !up.has(y)) todo.push(y);
    }
    return into;
  };
  // A file that loads two layouts, or two headers, shows one of them at a time, so it says nothing about either.
  const kinds = new Map(); // file -> { list: the layouts it loads, count: how many of each kind }
  const framesIn = (p) => {
    if (!kinds.has(p)) {
      const out = { list: [...loads.get(p) || []].filter(isFrame), count: new Map() };
      for (const y of out.list) out.count.set(kindOfFrame(y), (out.count.get(kindOfFrame(y)) || 0) + 1);
      kinds.set(p, out);
    }
    return kinds.get(p);
  };
  const either = (p, x) => isFrame(x) && framesIn(p).count.get(kindOfFrame(x)) > 1;
  const answers = new Map();
  const shown = new Map();
  return {
    // The files that are on a page with this one.
    onPageOf(file) {
      if (answers.has(file)) return answers.get(file);
      const on = down(file, new Set());
      answers.set(file, on);
      // The files that load this one share its page, unless it is a page of its own: one that holds an action, itself or in a
      // file it loads, and is no layout. An app loads its login page and its order page, and never shows both at once.
      const hosts = new Set([file]);
      if (isFrame(file) || ![...on].some(hasAction)) {
        const todo = [file];
        while (todo.length) {
          const x = todo.pop();
          for (const p of loadedBy.get(x) || []) if (!hosts.has(p) && more() && !either(p, x)) { hosts.add(p); if (isFrame(p)) todo.push(p); }
        }
      }
      for (const h of hosts) if (h !== file) down(h, on);
      for (const h of hosts) for (const x of framed.get(h) || []) { if (steps >= MAX_STEPS) return on; down(x, on); }
      return on;
    },
    // The files that a page shows, when this is the page's own file: what it loads, the layouts above it, and of a file that
    // loads it only the layouts, headers and footers. One index file can show many pages, one at a time.
    shownBy(file) {
      if (shown.has(file)) return shown.get(file);
      const on = down(file, new Set());
      shown.set(file, on);
      for (const l of framesFor.get(file) || []) down(l, on);
      const seen = new Set();
      const todo = [file];
      while (todo.length) {
        for (const p of loadedBy.get(todo.pop()) || []) {
          if (seen.has(p) || !more()) continue;
          seen.add(p);
          for (const y of framesIn(p).list) if (!either(p, y)) down(y, on);
          if (isFrame(p)) { on.add(p); todo.push(p); }
        }
      }
      return on;
    }
  };
}

// Why an action is incomplete, in words. where: the files that hold the Quick Check script tag it would need.
const REASONS = {
  no_script: () => 'The Track Tack is there, but no Quick Check script tag is in the code.',
  script_elsewhere: (where) => `The Track Tack is there, and the Quick Check script tag is in ${where}. The code does not show that this page loads it.`,
  other_button: (where) => `The Quick Check script tag in ${where} names this id for a button of its own page. This button needs its own Quick Check.`,
  same_page: (where) => `This page already has a Quick Check for another button with the same id, in ${where}. Give this button an id of its own.`,
  id_elsewhere: (where) => `The Quick Check script tag in ${where} names this button. The code does not show that this page loads it.`
};
const some = (list) => list.slice(0, 3).map((f) => `"${words(f)}"`).join(', ') + (list.length > 3 ? ` and ${list.length - 3} more` : '');

function checkRepo(root) {
  const base = path.resolve(root);
  const scan = scanRepo(base, { at: true });
  const texts = new Map();
  const read = (rel) => {
    if (!texts.has(rel)) {
      let t = '';
      try { t = fs.readFileSync(path.join(base, rel), 'utf8'); } catch (e) { t = ''; }
      texts.set(rel, t);
    }
    return texts.get(rel);
  };
  const codes = new Map();
  const codeOf = (rel) => {
    if (!codes.has(rel)) codes.set(rel, withoutComments(read(rel)));
    return codes.get(rel);
  };
  const scriptFiles = [];
  const installCode = { pinned: [], scriptTag: [], fromCode: [] };
  const namedIn = new Map(); // a button id -> the files whose Quick Check script tag names it
  const notOpened = { folders: 0, files: 0 };
  const python = { files: [], notRead: 0 };
  const files = walk(base, notOpened, python);
  for (const rel of files) {
    const text = read(rel);
    if (!/quick-check-inject|botbuster-script/i.test(text)) continue;
    const mk = marksIn(text, codeOf(rel));
    if (mk.script) scriptFiles.push(rel);
    for (const kind of mk.kinds) installCode[kind].push(rel);
    for (const id of mk.ids) { const list = namedIn.get(id); if (list) list.push(rel); else namedIn.set(id, [rel]); }
  }
  scriptFiles.sort();
  for (const list of [...Object.values(installCode), ...namedIn.values()]) list.sort();
  const scriptFound = scriptFiles.length > 0;
  // The server pass check. Only a file with qc_pass or the name of AI Install's pass check function in it is read for
  // it (passInfo). A Python file is read once here and not kept, as it has no action.
  const infos = new Map(); // file -> passInfo
  const server = new Map(); // every server file the pass check reads -> its kind, for the ties by path
  const keyInBrowser = [];
  const look = (rel, kind, text) => {
    if (kind === 'page' || kind === 'browser') {
      if (sendsKey(kind, text, kind === 'page' ? codeOf(rel) : '')) keyInBrowser.push(rel);
      return;
    }
    server.set(rel, kind);
    if (text.includes('qc_pass') || HELPERS.some((h) => text.includes(h))) infos.set(rel, passInfo(rel, text, kind));
  };
  for (const rel of files) {
    const kind = kindOf(rel, read(rel));
    if (kind) look(rel, kind, read(rel));
  }
  for (const rel of python.files) {
    let text = '';
    try { text = fs.readFileSync(path.join(base, rel), 'utf8'); } catch (e) { python.notRead++; continue; }
    look(rel, 'python', text);
  }
  keyInBrowser.sort();
  // A call of AI Install's function counts where some server file defines it with the pass check code. Then each file
  // knows where its pass check runs, which of its routes run it, and whether its pass check code is called at all.
  const defined = new Set();
  for (const i of infos.values()) for (const h of i.holders) if (HELPERS.includes(h)) defined.add(h);
  const called = new Set();
  for (const i of infos.values()) {
    i.inline = i.sites.some((s) => !s.name);
    i.sites = i.sites.filter((s) => !s.name || !HELPERS.includes(s.name) || defined.has(s.name));
    for (const s of i.sites) if (s.name && HELPERS.includes(s.name)) called.add(s.name);
    i.sites = i.sites.map((s) => s.at).sort((x, y) => x - y);
  }
  // Another name, named in another file of the same language. The names of those files are read in one pass, only
  // when such a name is needed. Python files are not kept, so a Python function called only from another file counts
  // as called.
  let usedIn = null; // name -> the files that name it
  const usedElsewhere = (name, info) => {
    if (info.kind === 'python') return true;
    if (!usedIn) {
      usedIn = new Map();
      const wanted = new Set();
      for (const i of infos.values()) for (const h of i.holders) if (!HELPERS.includes(h) && !i.used.has(h)) wanted.add(h);
      for (const [rel, kind] of server) {
        if (kind === 'python') continue;
        for (const m of read(rel).matchAll(NAME)) {
          if (!wanted.has(m[0])) continue;
          const set = usedIn.get(m[0]);
          if (set) set.add(rel); else usedIn.set(m[0], new Set([rel]));
        }
      }
    }
    for (const rel of usedIn.get(name) || []) if (rel !== info.file && server.get(rel) === info.kind) return true;
    return false;
  };
  for (const i of infos.values()) {
    i.inUse = i.inline || i.holders.some((h) => i.used.has(h) || (HELPERS.includes(h) ? called.has(h) : usedElsewhere(h, i)));
    const ran = new Set(i.fns.filter((f) => within(i.sites, f.bodyStart, f.end)).map((f) => f.name));
    for (const r of i.routes) r.checked = within(i.sites, r.start, r.end) || r.args.some((n) => ran.has(n));
    i.checked = i.sites.length > 0 && i.routes.length === 0;
  }
  const byFile = (x, y) => (x.file < y.file ? -1 : x.file > y.file ? 1 : 0);
  const passFiles = [...infos.values()].filter((i) => i.hasCode || i.sites.length).map((i) => ({ file: i.file, language: i.kind })).sort(byFile);
  const notCalled = [...infos.values()].filter((i) => i.hasCode && !i.inUse).map((i) => i.file).sort();
  // Indexes, so a form looks only at the files and routes that end with its path: the files by the last one to four
  // parts of their path and of the route they answer, the routes by their whole path, and the index files by folder.
  const push = (map, k, v) => { const list = map.get(k); if (list) list.push(v); else map.set(k, [v]); };
  const SUFFIX = 4;
  const bySuffix = new Map();
  const indexByDir = new Map();
  const companions = new Map(); // folder -> its SvelteKit +page.server file
  for (const rel of server.keys()) {
    const keys = new Set();
    for (const parts of [rel.toLowerCase().split('/'), serverRoute(rel)]) for (let k = 1; k <= Math.min(SUFFIX, parts.length); k++) keys.add(parts.slice(-k).join('/'));
    for (const k of keys) push(bySuffix, k, rel);
    if (ROUTE_FILE.has(routeName(rel))) push(indexByDir, path.posix.dirname(rel), rel);
    if (routeName(rel) === '+page.server') companions.set(path.posix.dirname(rel), rel);
  }
  const routesByPath = new Map(); // a route's path ('' for '/') -> [its file's passInfo, the route]
  let deepest = 0;
  for (const i of infos.values()) for (const r of i.routes) { push(routesByPath, r.parts.join('/'), [i, r]); deepest = Math.max(deepest, r.parts.length); }
  // Files tied by their path. Every one of them must run the pass check, since a second copy that does not (a backup)
  // makes the tie unsure. A file that defines routes is tied by its routes only.
  const byFiles = (list) => {
    const tied = [...new Set(list)].filter((rel) => !(infos.has(rel) && infos.get(rel).routes.length)).sort();
    if (!tied.length) return null;
    if (tied.every((rel) => infos.has(rel) && infos.get(rel).checked)) return { found: tied[0] };
    const unused = tied.find((rel) => infos.has(rel) && infos.get(rel).hasCode && !infos.get(rel).inUse);
    return unused ? { notCalled: unused } : null;
  };
  // Routes tied by their path: one whose handler runs the pass check is enough. A form sent with get skips post routes.
  const byRoutes = (list, get) => {
    const hit = list.filter(([, r]) => !(get && r.post));
    const ok = hit.find(([, r]) => r.checked);
    if (ok) return { found: ok[0].file };
    const unused = hit.find(([i]) => i.hasCode && !i.inUse);
    return unused ? { notCalled: unused[0].file } : null;
  };
  // One answer for each form file with no action, each folder and target for the first page, and each other target, as
  // many forms share one action.
  const answers = new Map();
  const answer = (formFile, target) => {
    const key = !target ? formFile : (target.root ? path.posix.dirname(formFile) : '') + '\0' + JSON.stringify(target);
    if (answers.has(key)) return answers.get(key);
    const hits = [];
    if (!target) { // its own page: its own file, or the server file SvelteKit pairs with the page
      if (server.has(formFile)) hits.push(byFiles([formFile]));
      const pair = routeName(formFile) === '+page' ? companions.get(path.posix.dirname(formFile)) : null;
      if (pair) hits.push(byFiles([pair]));
    } else if (target.root) { // an index file at the top, or in a web folder that holds the form, or a route for '/'
      const formDir = path.posix.dirname(formFile);
      let list = indexByDir.get('.') || [];
      const dirs = formDir === '.' ? [] : formDir.split('/');
      for (let k = 1; k <= dirs.length; k++) if (DOCROOTS.has(dirs[k - 1])) list = list.concat(indexByDir.get(dirs.slice(0, k).join('/')) || []);
      hits.push(byFiles(list));
      hits.push(byRoutes(routesByPath.get('') || [], target.get));
    } else if (!target.nowhere) {
      const p = target.parts;
      let list = bySuffix.get(p.slice(-Math.min(SUFFIX, p.length)).join('/')) || [];
      if (p.length > SUFFIX) list = list.filter((rel) => endsWith(rel.toLowerCase().split('/'), p) || endsWith(serverRoute(rel), p));
      hits.push(byFiles(list));
      // A full address names the route's whole path; a relative one ends with the route.
      let routes = [];
      if (target.absolute) routes = routesByPath.get(p.join('/')) || [];
      else for (let k = 1; k <= Math.min(deepest, p.length); k++) routes = routes.concat(routesByPath.get(p.slice(-k).join('/')) || []);
      hits.push(byRoutes(routes, target.get));
    }
    const found = hits.find((h) => h && h.found);
    const unused = hits.find((h) => h && h.notCalled);
    const out = found ? ['found', found.found] : unused ? ['notCalled', unused.notCalled] : [passFiles.length ? 'elsewhere' : 'missing', null];
    answers.set(key, out);
    return out;
  };
  // Each action's code, its button ids, and which file holds a button of which id. The pages are read only when a mark needs them.
  const parts = scan.actions.map((a) => { const block = blockOf(codeOf(a.file), a); return { a, block, ids: buttonIds(block), tt: TRACK_TACK.test(block) }; });
  const holds = new Set();
  for (const p of parts) for (const id of p.ids) holds.add(p.a.file + '\0' + id);
  const actionFiles = new Set(parts.map((p) => p.a.file));
  let pages = null;
  const shares = (script, file) => {
    if (script === file) return true;
    if (!pages) pages = pagesOf(files, codeOf, (rel) => actionFiles.has(rel));
    return pages.onPageOf(script).has(file);
  };
  const actions = parts.map(({ a, block, ids, tt }) => {
    // A script tag of another file that names an id of a button in its own file means that button, not this one.
    const mine = ids.filter((id) => namedIn.has(id));
    const named = mine.length === 1 ? namedIn.get(mine[0]) : [...new Set(mine.flatMap((id) => namedIn.get(id)))].sort();
    const own = (f) => mine.some((id) => holds.has(f + '\0' + id));
    const qc = named.includes(a.file) || named.some((f) => !own(f) && shares(f, a.file));
    const script = qc || (tt && scriptFiles.some((f) => shares(f, a.file)));
    const by = [qc ? 'QC' : null, tt ? 'TT' : null].filter(Boolean);
    const status = script ? 'protected' : tt || named.length ? 'incomplete' : 'unprotected';
    let reasonCode = null;
    let where = named;
    if (status === 'incomplete') {
      const here = named.every(own) ? named.filter((f) => shares(f, a.file)) : [];
      if (!named.length) { reasonCode = scriptFound ? 'script_elsewhere' : 'no_script'; where = scriptFiles; }
      else if (here.length) { reasonCode = 'same_page'; where = here; }
      else reasonCode = named.every(own) ? 'other_button' : 'id_elsewhere';
    }
    const reason = reasonCode && REASONS[reasonCode](some(where));
    let passCheck = null;
    let passCheckFile = null;
    if (a.submissionType === 'form' && a.emailElement) [passCheck, passCheckFile] = answer(a.file, targetOf(block, a.file));
    return { actionId: a.actionId, actionName: a.actionName, file: a.file, line: a.line, submissionType: a.submissionType,
      emailElement: a.emailElement, suggested: a.suggested, status, protectedBy: by, reasonCode, reason, passCheck, passCheckFile };
  });
  const count = (f) => actions.filter(f).length;
  const totals = {
    actions: actions.length,
    protected: count((a) => a.status === 'protected'),
    incomplete: count((a) => a.status === 'incomplete'),
    unprotected: count((a) => a.status === 'unprotected'),
    unprotectedQuickCheck: count((a) => a.status === 'unprotected' && a.suggested === 'QC')
  };
  const filesSkipped = Object.assign({}, scan.filesSkipped, { foldersNotOpened: notOpened.folders, filesNotOpened: notOpened.files });
  return { root: scan.root, filesScanned: scan.filesScanned, filesSkipped, scriptFound, scriptFiles, installCode,
    passCheckFiles: passFiles, passCheckNotCalled: notCalled, serverKeyInBrowser: keyInBrowser, pythonFilesNotRead: python.notRead,
    pythonFilesPastLimit: !!python.pastLimit, totals, actions };
}

// The files that were not read, in words, or '' when every file was read.
function notRead(result) {
  const s = result.filesSkipped;
  const out = [];
  if (s.tooLarge) out.push(`${s.tooLarge} over ${MAX_FILE_BYTES / 1024} KB`);
  if (s.overLimit) out.push(`${s.overLimit} past the limit of ${MAX_FILES} files`);
  if (s.foldersNotOpened) out.push(`all files in ${s.foldersNotOpened} folder${s.foldersNotOpened === 1 ? '' : 's'} that could not be opened`);
  if (s.filesNotOpened) out.push(`${s.filesNotOpened} that could not be opened`);
  return out.join(' and ');
}

// Why a check with this --fail-on fails, or null when it passes.
function whyFailed(result, failOn) {
  if (failOn !== 'unprotected' && failOn !== 'unprotected-qc') return null;
  const t = result.totals;
  const why = [];
  if (failOn === 'unprotected') {
    if (t.unprotected + t.incomplete) why.push(`Actions that are not protected: ${t.unprotected + t.incomplete} of ${t.actions}.`);
  } else {
    const open = result.actions.filter((a) => a.suggested === 'QC' && a.status !== 'protected').length;
    if (open) why.push(`Forms with an email field that are not protected: ${open}.`);
  }
  const skipped = notRead(result);
  if (skipped) why.push(`Files that were not read: ${skipped}. Their actions are not known. Choose a smaller folder to scan, or leave fail-on at none.`);
  return why.length ? 'The check fails. ' + why.join(' ') : null;
}
const failed = (result, failOn) => whyFailed(result, failOn) !== null;

// A name from the scanned code as plain words in the report: no control or invisible character, and every sign that
// Markdown, or the log of a CI job, could read as more than text gets a backslash.
const words = (v) => String(v).replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]+/g, ' ').trim();
const cell = (v) => words(v === null || v === undefined ? '' : v).replace(/[\\`*_{}[\]()<>#+!|~&@:$%^]/g, '\\$&').replace(/\bwww\./gi, 'www\\.') || '-';
const LABEL = { protected: 'Protected', incomplete: 'Incomplete', unprotected: 'Not protected' };
const PASS_LABEL = { elsewhere: "Not matched to this form's handler", missing: 'Not found' };
const LANGUAGE = { php: 'PHP', node: 'Node.js', python: 'Python' };
const fileList = (list) => list.map(cell).join(', ');

function markdown(result) {
  const t = result.totals;
  const out = ['## Bot Buster install check', ''];
  out.push(`Scanned ${result.filesScanned} files and found ${t.actions} actions: ${t.protected} protected, ${t.unprotected} not protected` +
    ` (${t.unprotectedQuickCheck} of them with an email field for a Quick Check), ${t.incomplete} incomplete.`);
  out.push('');
  out.push(result.scriptFound
    ? `Quick Check script tag found in: ${fileList(result.scriptFiles)}.`
    : 'No Quick Check script tag was found in the code. A Quick Check or a Track Tack needs it on the page.');
  out.push('');
  if (result.scriptFound) {
    const ic = result.installCode;
    const how = [ic.pinned.length ? `Integrity Armor pinned install code in: ${fileList(ic.pinned)}.` : 'The pinned install code (Integrity Armor) is not used.'];
    if (ic.scriptTag.length) how.push(`Plain script tag in: ${fileList(ic.scriptTag)}.`);
    if (ic.fromCode.length) how.push(`Script added from code in: ${fileList(ic.fromCode)}.`);
    out.push(how.join(' '), '');
  }
  const skipped = notRead(result);
  if (result.passCheckFiles.length || result.serverKeyInBrowser.length || result.actions.some((a) => a.passCheck)) {
    out.push(result.passCheckFiles.length
      ? `Integrity Armor server pass check code found in: ${result.passCheckFiles.map((p) => `${cell(p.file)} (${LANGUAGE[p.language]})`).join(', ')}.`
      : 'No Integrity Armor server pass check was found in the PHP, Node.js or Python code.');
    if (result.passCheckNotCalled.length) out.push(`Helper added but not called: ${fileList(result.passCheckNotCalled)}. Call it in the code that receives the form, before the form is accepted.`);
    if (result.serverKeyInBrowser.length) out.push(`Your server key may be in browser code: ${fileList(result.serverKeyInBrowser)}. Anyone can read browser code, so keep the key and the pass check on your server.`);
    if (result.pythonFilesNotRead) out.push(`Python files that were not read for the pass check: ${result.pythonFilesNotRead}.`);
    if (result.pythonFilesPastLimit) out.push(`Python files past the limit of ${MAX_FILES} files were not read for the pass check.`);
    out.push('');
  }
  if (skipped) out.push(`Files that were not read: ${skipped}. Their actions are not in this report.`, '');
  if (t.actions) {
    out.push('| Status | Action | File | Line | Suggested | Email field | Server pass check |', '|---|---|---|---|---|---|---|');
    const order = { unprotected: 0, incomplete: 1, protected: 2 };
    const rows = result.actions.slice().sort((a, b) => order[a.status] - order[b.status]);
    const partial = skipped || result.pythonFilesNotRead > 0 || result.pythonFilesPastLimit; // a file not read may hold it
    for (const a of rows.slice(0, MAX_ROWS)) {
      const status = LABEL[a.status] + (a.protectedBy.length ? ' (' + a.protectedBy.join(' + ') + ')' : '');
      const pass = !a.passCheck ? '-' : a.passCheck === 'found' ? 'Found in ' + cell(a.passCheckFile)
        : a.passCheck === 'notCalled' ? 'Helper added but not called in ' + cell(a.passCheckFile)
          : a.passCheck === 'missing' && partial ? 'Not found in the files read' : PASS_LABEL[a.passCheck];
      out.push(`| ${status} | ${cell(a.actionName)} | ${cell(a.file)} | ${a.line} | ${a.suggested === 'QC' ? 'Quick Check' : 'Track Tack'} | ${cell(a.emailElement)} | ${pass} |`);
    }
    if (rows.length > MAX_ROWS) out.push('', `The first ${MAX_ROWS} of ${rows.length} actions are listed; the JSON format lists all of them.`);
    const why = rows.filter((a) => a.reason);
    if (why.length) out.push('', 'Incomplete, and why:', ...why.slice(0, MAX_ROWS).map((a) => `- ${cell(a.actionName)}, ${cell(a.file)}, line ${a.line}: ${cell(a.reason)}`));
    const states = new Set(result.actions.map((a) => a.passCheck));
    if (states.has('found')) out.push('', 'Found means the pass check runs in the code that receives the form. Send the form once with no pass to see that it is refused.');
    if (states.has('elsewhere')) out.push('', "Not matched to this form's handler means a pass check is in your code, but this check could not match it to the code that receives this form. Check that code yourself.");
    out.push('');
  }
  out.push('This check reads the code only. A Quick Check added outside the code, for example by a tag manager, is not seen.');
  return out.join('\n') + '\n';
}

function outputs(result) {
  const t = result.totals;
  return [`actions=${t.actions}`, `protected=${t.protected}`, `unprotected=${t.unprotected}`, `incomplete=${t.incomplete}`,
    `unprotected-quick-check=${t.unprotectedQuickCheck}`, `script-found=${result.scriptFound}`].join('\n') + '\n';
}

const USAGE = 'usage: node coverage-check.js [folder] [--format md|json|outputs] [--fail-on none|unprotected-qc|unprotected]';

function main(argv) {
  let folder = '.'; let format = 'md'; let failOn = 'none'; let seenFolder = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--format') format = argv[++i];
    else if (a === '--fail-on') failOn = argv[++i];
    else if (a === '-h' || a === '--help') return { code: 0, out: USAGE + '\n' };
    else if (!a.startsWith('--') && !seenFolder) { folder = a; seenFolder = true; }
    else return { code: 2, err: `${words('unknown argument: ' + a)}\n${USAGE}\n` };
  }
  if (!FORMATS.includes(format)) return { code: 2, err: `--format must be one of ${FORMATS.join(', ')}\n` };
  if (!FAIL_ON.includes(failOn)) return { code: 2, err: `--fail-on must be one of ${FAIL_ON.join(', ')}\n` };
  let result;
  try { result = checkRepo(folder); } catch (e) { return { code: 2, err: words(`cannot scan ${folder}: ${e.message}`) + '\n' }; }
  const out = format === 'json' ? JSON.stringify(result, null, 1) + '\n' : format === 'outputs' ? outputs(result) : markdown(result);
  const why = whyFailed(result, failOn);
  return why ? { code: 1, out, err: why + '\n' } : { code: 0, out };
}

if (require.main === module) {
  const r = main(process.argv.slice(2));
  if (r.out) process.stdout.write(r.out);
  if (r.err) process.stderr.write(r.err);
  process.exitCode = r.code;
}

module.exports = { marksIn, withoutComments, pagesOf, checkRepo, markdown, outputs, failed, whyFailed, main, FAIL_ON };
