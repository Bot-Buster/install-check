'use strict';
/* Bot Buster scan: lists the forms and buttons of a website's code that could be protected actions.

   It reads the code where it runs, READ ONLY, and lists every form and every button that could be a protected action:
   the button text, the file and line, and the email field a Quick Check would read. It returns names, paths, line
   numbers and short selectors only. It never returns a line of source code, so nothing secret in the code can leave
   the machine through this list. The monthly uses, the importance and the score of an action are left empty (null):
   the scan does not guess them.

   Two cases:
     two email forms on one page: both are listed and marked pageHasMultipleEmailForms (the Quick Check script reads
                 one tag per page).
     an action with no email field: suggested Track Tack, because a Quick Check needs an email field.
   Reading a tag: a '>' inside a quoted attribute value, a template tag (<?= ?>, <%= %>, {{ }}, {% %}) or a {...}
   expression does not end the tag, so <input value="<?= $email ?>" id="email"> is one tag with its own id. Every
   search reads each stretch of a file once, so a page with thousands of unclosed tags is read in linear time.
   No dependency, no network, no child process, no write. */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const SKIP_DIRS = new Set(['node_modules', '.git', '.svn', '.hg', 'dist', 'build', '.svelte-kit', '.next', '.nuxt', 'out',
  'vendor', 'coverage', '.cache', '.turbo', '.output', 'public/build', 'storage', 'tmp']);
const EXTS = new Set(['.html', '.htm', '.svelte', '.vue', '.jsx', '.tsx', '.js', '.ts', '.php', '.erb', '.hbs', '.ejs',
  '.twig', '.liquid', '.cshtml', '.razor', '.astro']);
const MAX_FILE_BYTES = 512 * 1024;
const MAX_FILES = 5000;
const MAX_NAME = 80;

const FORM_OPEN = /<form\b/gi;
const FORM_CLOSE = /<\/form\s*>/gi;
const INPUT_OPEN = /<input\b/gi;
const BUTTON_OR_INPUT = /<(?:button|input)\b/gi;
const BUTTON_CLOSE = /<\/button>/gi;
const TEMPLATE_OPEN = /<[?%]|\{[{%]/g;
const SUBMIT_TYPE = /\btype\s*=\s*["']?(?:submit|image)\b/i;
const ON_CLICK = /\bon(?::)?click\b|@click|\(click\)|v-on:click|onClick/i;

/* next(pattern, from): the first match at or after from, as { index, end }, or null. A string pattern is matched as
   written; a RegExp needs the g flag. One answer per pattern is kept, so a question from a later position inside the
   same stretch is answered without reading it again, and "no match" answers every later position at once. */
function finder(text) {
  const memo = new Map();
  return function next(pat, from) {
    const m = memo.get(pat);
    if (m && from >= m.from && (m.hit === null || from <= m.hit.index)) return m.hit;
    let hit = null;
    if (typeof pat === 'string') {
      const i = text.indexOf(pat, from);
      if (i >= 0) hit = { index: i, end: i + pat.length };
    } else {
      pat.lastIndex = from;
      const r = pat.exec(text);
      if (r) hit = { index: r.index, end: r.index + r[0].length };
    }
    memo.set(pat, { from, hit });
    return hit;
  };
}
// The '}' that closes the '{' at i, or -1. Every pair in the text is found in one pass, the first time one is needed.
function braceMatcher(text) {
  let match = null;
  return (i) => {
    if (!match) {
      match = new Int32Array(text.length).fill(-1);
      const open = [];
      for (let k = 0; k < text.length; k++) {
        const c = text.charCodeAt(k);
        if (c === 123) open.push(k);
        else if (c === 125 && open.length) match[open.pop()] = k;
      }
    }
    return match[i];
  };
}
/* quotes: where a quoted value that is read from a given place ends (quotedEnd). lost: one byte per character, made by the
   first tag walk that finds no end (tagEnd), with a bit for each way that place was passed. Both keep an answer that was
   already found, so no stretch is read again for a later tag. */
function reader(text) {
  return { text, next: finder(text), brace: braceMatcher(text), quotes: { '"': new Map(), "'": new Map() }, lost: null };
}
// A template tag that starts at i (<? ?>, <% %>, {{ }}, {% %}): the offset just past its end, or -1 when it never ends.
function templateEnd(r, i) {
  const a = r.text[i];
  const b = r.text[i + 1];
  const close = a === '<' ? (b === '?' ? '?>' : '%>') : (b === '{' ? '}}' : '%}');
  const c = r.next(close, i + 2);
  return c ? c.end : -1;
}
// A quoted attribute value that starts at i: the offset just past its closing quote, or -1. A template tag inside the
// value may hold the same quote (value="<?= $a["b"] ?>"), so it is passed over whole.
function quotedEnd(r, i) {
  const q = r.text[i];
  const known = r.quotes[q];
  const passed = [];
  let pos = i + 1;
  let end = known.get(pos);
  while (end === undefined) {
    passed.push(pos);
    const k = r.next(q, pos);
    const t = k ? r.next(TEMPLATE_OPEN, pos) : null;
    if (!k) end = -1;
    else if (!t || t.index > k.index) end = k.end;
    else {
      pos = templateEnd(r, t.index);
      end = pos < 0 ? -1 : known.get(pos);
    }
  }
  for (const p of passed) known.set(p, end);
  return end;
}
/* The end of the tag that starts at r.text[i] === '<': the offset just past its '>', or -1 when no '>' follows. A '>'
   in a quoted value, in a template tag, or in a {...} expression where an attribute or its value starts does not end
   the tag. When one of those is never closed, the first '>' ends the tag, as before. onSpan(start, end, kind), when
   given, is told each quoted value ('attr'), template tag and expression ('code') inside the tag.
   What follows a place depends only on the place and on before, so a walk that comes to a place an earlier walk passed
   the same way without finding an end finds none either, and stops there (onSpan still gets the spans up to the '>'). */
const PASSED = { start: 1, space: 2, eq: 4, value: 8 };
function tagEnd(r, i, onSpan) {
  const text = r.text;
  const gt = r.next('>', i + 1);
  if (!gt) return -1;
  const plain = gt.end;
  const n = text.length;
  const span = onSpan || (() => {});
  let j = i + 1;
  while (j < n && /[\w:.-]/.test(text[j])) j++;
  let before = 'start';
  const passed = [];
  const noEnd = () => {
    if (!r.lost) r.lost = new Uint8Array(n);
    for (const p of passed) r.lost[p >> 4] |= p & 15;
    return plain;
  };
  while (j < n) {
    const c = text.charCodeAt(j);
    const d = text.charCodeAt(j + 1);
    if (c === 62) return j + 1;
    if (r.lost && (r.lost[j] & PASSED[before]) && (!onSpan || j >= plain)) return noEnd();
    passed.push(j * 16 + PASSED[before]);
    if (c === 34 || c === 39) {
      const e = quotedEnd(r, j);
      if (e < 0) return noEnd();
      span(j, e, 'attr');
      j = e; before = 'value'; continue;
    }
    if ((c === 60 && (d === 63 || d === 37)) || (c === 123 && (d === 123 || d === 37))) {
      const e = templateEnd(r, j);
      if (e < 0) return noEnd();
      span(j, e, 'code');
      j = e; before = 'value'; continue;
    }
    if (c === 123 && before !== 'value') {
      const m = r.brace(j);
      if (m < 0) return noEnd();
      span(j, m + 1, 'code');
      j = m + 1; before = 'value'; continue;
    }
    if (c === 61) before = 'eq';
    else if (c === 32 || c === 9 || c === 10 || c === 13 || c === 12) { if (before !== 'eq') before = 'space'; }
    else before = 'value';
    j++;
  }
  return noEnd();
}
// Every tag opened by re (e.g. /<input\b/gi) in r.text, in order, as { index, end }. A tag inside another one's
// attribute value is passed over with it.
function tagsOf(r, re) {
  const out = [];
  let pos = 0;
  for (;;) {
    const o = r.next(re, pos);
    if (!o) break;
    const e = tagEnd(r, o.index);
    if (e < 0) break;
    out.push({ index: o.index, end: e });
    pos = e;
  }
  return out;
}
// Line numbers by binary search over the line starts, found once.
function lineIndex(text) {
  let starts = null;
  return (index) => {
    if (!starts) {
      starts = [0];
      for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
    }
    let lo = 0; let hi = starts.length - 1;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid] <= index) lo = mid; else hi = mid - 1; }
    return lo + 1;
  };
}

// s.replace(/<open>[^<close>]*<close>/g, ' ') in one pass: after an opener with no closer, no later opener has one.
function stripPairs(s, open, close) {
  let out = '';
  let i = 0;
  for (;;) {
    const a = s.indexOf(open, i);
    if (a < 0) break;
    const b = s.indexOf(close, a + 1);
    if (b < 0) break;
    out += s.slice(i, a) + ' ';
    i = b + 1;
  }
  return out + s.slice(i);
}
// a short, quote-free label or selector value: the scan never hands back raw source
function clean(s, max = MAX_NAME) {
  const t = stripPairs(stripPairs(String(s || ''), '<', '>'), '{', '}').replace(/[`"'<>\\]/g, '')
    .replace(/\s+/g, ' ').trim();
  return t.length > max ? t.slice(0, max - 3) + '...' : t;
}
function attr(tag, name) {
  const m = new RegExp('\\b' + name + '\\s*=\\s*(?:"([^"]*)"|\'([^\']*)\'|([^\\s>]+))', 'i').exec(tag);
  return m ? (m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[3]) : null;
}
function isEmailInput(tag) {
  if (!/^<input\b/i.test(tag)) return false;
  const type = (attr(tag, 'type') || '').toLowerCase();
  if (type === 'email') return true;
  if (['hidden', 'submit', 'button', 'checkbox', 'radio', 'password', 'file', 'image', 'reset'].includes(type)) return false;
  const hay = [attr(tag, 'name'), attr(tag, 'id'), attr(tag, 'autocomplete'), attr(tag, 'placeholder')].join(' ');
  return /e-?mail/i.test(hay);
}
function selectorOf(tag) {
  const id = clean(attr(tag, 'id'), 60);
  if (id && /^[A-Za-z][\w-]*$/.test(id)) return '#' + id;
  const name = clean(attr(tag, 'name'), 60);
  if (name && /^[\w[\].-]+$/.test(name)) return `input[name="${name}"]`;
  return 'input[type="email"]';
}
/* Every button in block: a <button> with its closing tag, or an <input> of type submit or image. Each one is
   { index, end, kind, text }: index and end are the offsets of its opening tag in block. */
function buttonsIn(block, r) {
  const rd = r || reader(block);
  const out = [];
  let pos = 0;
  for (;;) {
    const o = rd.next(BUTTON_OR_INPUT, pos);
    if (!o) break;
    const i = o.index;
    if (block.slice(i, i + 7).toLowerCase() === '<button') {
      if (!rd.next(BUTTON_CLOSE, i)) { pos = i + 1; continue; }
      const e = tagEnd(rd, i);
      if (e < 0) break;
      const c = rd.next(BUTTON_CLOSE, e);
      if (!c) { pos = e; continue; }
      const inner = block.slice(i + 7, e - 1);
      const type = (attr('<button' + inner + '>', 'type') || 'submit').toLowerCase();
      out.push({ index: i, end: e, kind: type, text: clean(block.slice(e, c.index)) || clean(attr('<b' + inner + '>', 'aria-label')) || clean(attr('<b' + inner + '>', 'title')) });
      pos = c.end;
    } else {
      const e = tagEnd(rd, i);
      if (e < 0) break;
      const inner = block.slice(i + 6, e - 1);
      if (SUBMIT_TYPE.test(inner)) out.push({ index: i, end: e, kind: 'submit', text: clean(attr('<i' + inner + '>', 'value')) || clean(attr('<i' + inner + '>', 'aria-label')) });
      pos = e;
    }
  }
  return out;
}
function actionId(rel, line, label) {
  return 'a-' + crypto.createHash('sha256').update(rel + ':' + line + ':' + label).digest('hex').slice(0, 10);
}

// opts.at: each action also carries at = [start, end], the offsets of its form block or of its button's opening tag in
// text, so a caller reads exactly the code the scan listed. Without opts.at no offset is returned.
function scanText(text, rel, opts) {
  const withAt = !!(opts && opts.at);
  const r = reader(text);
  const lineAt = lineIndex(text);
  const actions = [];
  const covered = [];
  let pos = 0;
  for (;;) {
    const o = r.next(FORM_OPEN, pos);
    if (!o) break;
    const e = tagEnd(r, o.index);
    if (e < 0) break;
    const c = r.next(FORM_CLOSE, e);
    if (!c) break;
    const block = text.slice(o.index, c.end);
    const open = text.slice(o.index, e);
    covered.push([o.index, c.end]);
    const br = reader(block);
    const email = tagsOf(br, INPUT_OPEN).map((t) => block.slice(t.index, t.end)).find(isEmailInput);
    const subs = buttonsIn(block, br).filter((b) => b.kind === 'submit');
    const button = subs.length ? subs[0].text : '';
    const line = lineAt(o.index);
    const label = button || clean(attr(open, 'aria-label')) || clean(attr(open, 'name')) || clean(attr(open, 'id')) || 'Form';
    actions.push({
      actionId: actionId(rel, line, label), actionName: label, buttonName: button || null, page: rel, file: rel, line,
      submissionType: 'form', emailElement: email ? selectorOf(email) : null, suggested: email ? 'QC' : 'TT',
      estimatedMonthlyUses: null, actionImportance: null, shouldSecureScore: null
    });
    if (withAt) actions[actions.length - 1].at = [o.index, c.end];
    pos = c.end;
  }
  // a button outside every form that runs a handler is an action too (no email field, so a Track Tack candidate)
  let k = 0;
  for (const b of buttonsIn(text, r)) {
    while (k < covered.length && covered[k][1] <= b.index) k++;
    if (k < covered.length && b.index >= covered[k][0]) continue;
    if (!ON_CLICK.test(text.slice(b.index, b.end))) continue;
    const line = lineAt(b.index);
    const label = b.text || 'Button';
    actions.push({
      actionId: actionId(rel, line, label), actionName: label, buttonName: b.text || null, page: rel, file: rel, line,
      submissionType: 'button', emailElement: null, suggested: 'TT',
      estimatedMonthlyUses: null, actionImportance: null, shouldSecureScore: null
    });
    if (withAt) actions[actions.length - 1].at = [b.index, b.end];
  }
  const emailForms = actions.filter((a) => a.emailElement).length;
  for (const a of actions) a.pageHasMultipleEmailForms = emailForms > 1 && !!a.emailElement;
  return actions;
}

/* Track Tack placements: each page whose actions include a Track Tack, with the route the folder's layout gives it, the
   Track Tack actions there, and quickCheckOnPage. A Track Tack (data-bb-track-tack on the element) works only where the
   Quick Check script runs: quickCheckOnPage says whether a Quick Check action is listed on the same page, or the page
   already loads the Quick Check script. Names, paths and lines only, like the actions. route is null where the layout
   does not show it (a component, a PHP view). */
const routeJoin = (p) => '/' + String(p || '').split('/').filter((s) => s && !/^\(.*\)$/.test(s)).join('/');
const NOT_WEB_ROOT = new Set(['src', 'templates', 'views', 'components', 'layouts', 'partials', 'includes', 'lib']);
function routeOf(rel) {
  let m = /^(?:src\/)?routes\/(?:(.+)\/)?\+page\.svelte$/.exec(rel);
  if (m) return { route: routeJoin(m[1]), from: 'sveltekit' };
  m = /^(?:src\/)?app\/(?:(.+)\/)?page\.(?:tsx|jsx|ts|js)$/.exec(rel);
  if (m) return { route: routeJoin(m[1]), from: 'next-app' };
  m = /^(?:src\/)?pages\/(.+)\.(?:tsx|jsx|ts|js|vue)$/.exec(rel);
  if (m) return /(?:^|\/)_|^api\//.test(m[1]) ? null : { route: routeJoin(m[1].replace(/(?:^|\/)index$/, '')), from: 'pages' };
  m = /^(?:(?:public|static|www|htdocs)\/)?(.+\.html?)$/i.exec(rel);
  if (m && !NOT_WEB_ROOT.has(m[1].split('/')[0])) return { route: '/' + m[1].replace(/(?:^|\/)index\.html?$/i, (x) => (x.startsWith('/') ? '/' : '')), from: 'static' };
  return null;
}
function trackTackPlacements(actions, scriptPages) {
  const byPage = new Map();
  for (const a of actions) {
    if (!byPage.has(a.file)) byPage.set(a.file, { trackTacks: [], quickCheck: false });
    const g = byPage.get(a.file);
    if (a.suggested === 'TT') g.trackTacks.push({ actionId: a.actionId, actionName: a.actionName, line: a.line });
    else if (a.suggested === 'QC') g.quickCheck = true;
  }
  const out = [];
  for (const [page, g] of byPage) {
    if (!g.trackTacks.length) continue;
    const r = routeOf(page);
    out.push({ page, route: r ? r.route : null, routeFrom: r ? r.from : null, trackTacks: g.trackTacks, quickCheckOnPage: g.quickCheck || scriptPages.has(page) });
  }
  return out;
}

function scanRepo(root, opts = {}) {
  const base = path.resolve(root);
  const st = fs.statSync(base);
  if (!st.isDirectory()) throw new Error('not a folder: ' + root);
  const maxFiles = opts.maxFiles || MAX_FILES;
  const result = { root: path.basename(base), filesScanned: 0, filesSkipped: { tooLarge: 0, overLimit: 0 }, actions: [] };
  const scriptPages = new Set();
  const stack = [''];
  while (stack.length) {
    const relDir = stack.pop();
    let entries;
    try { entries = fs.readdirSync(path.join(base, relDir), { withFileTypes: true }); } catch (e) { continue; }
    entries.sort((a, b) => (a.name < b.name ? 1 : a.name > b.name ? -1 : 0));
    for (const e of entries) {
      const rel = relDir ? relDir + '/' + e.name : e.name;
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name) && !SKIP_DIRS.has(rel) && !e.name.startsWith('.')) stack.push(rel); continue; }
      if (!e.isFile() || !EXTS.has(path.extname(e.name).toLowerCase()) || /\.min\.js$/i.test(e.name)) continue;
      if (result.filesScanned >= maxFiles) { result.filesSkipped.overLimit++; continue; }
      let size;
      try { size = fs.statSync(path.join(base, rel)).size; } catch (err) { continue; }
      if (size > MAX_FILE_BYTES) { result.filesSkipped.tooLarge++; continue; }
      const text = fs.readFileSync(path.join(base, rel), 'utf8');
      result.filesScanned++;
      if (/quick-check-inject|botbuster-script/i.test(text)) scriptPages.add(rel);
      if (!/<form\b|<button\b|type\s*=\s*["']?submit/i.test(text)) continue;
      result.actions.push(...scanText(text, rel, { at: !!opts.at }));
    }
  }
  result.actions.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));
  result.trackTackPlacements = trackTackPlacements(result.actions, scriptPages);
  return result;
}

module.exports = { scanRepo, scanText, isEmailInput, buttonsIn, clean, reader, tagEnd, tagsOf, quotedEnd, templateEnd, routeOf, trackTackPlacements,
  SKIP_DIRS, EXTS, MAX_FILE_BYTES };
