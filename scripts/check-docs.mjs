// check-docs.mjs checks the documentation in docs/ before it is published on
// docs.deaconguard.io, without installing anything:
//
//   - every page is in docs/sidebars.js, and every sidebar entry has a page;
//   - every link to another page (./page.md, ../dir/page.md#heading) points to
//     a page that exists, and to a heading on it, if one is named;
//   - every image under /img/ exists in docs/static/img;
//   - every release of the newest 10 minor lines in CHANGELOG.md has upgrade
//     notes, and older lines have none;
//   - docs/static/llms.txt, the list of pages for AI tools, is up to date.
//
// Run it from the repository root: node scripts/check-docs.mjs
// After adding, moving or describing a page: node scripts/check-docs.mjs --write
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, normalize, relative, resolve } from 'node:path';

const root = resolve('docs');
const content = join(root, 'content');
const problems = [];

function pages(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return pages(path);
    return /\.mdx?$/.test(name) ? [path] : [];
  });
}

const id = (path) => relative(content, path).replace(/\.mdx?$/, '');

// Heading anchors as Docusaurus makes them: an explicit {#id}, or the text in
// lower case, without punctuation, with spaces as hyphens, numbered if repeated.
function anchors(text) {
  const seen = new Map();
  const found = new Set();
  let fenced = false;
  for (const line of text.split('\n')) {
    if (/^\s*(```|~~~)/.test(line)) fenced = !fenced;
    const heading = !fenced && line.match(/^#{1,6}\s+(.*?)\s*#*\s*$/);
    if (!heading) continue;
    const explicit = heading[1].match(/\{#([^}]+)\}\s*$/);
    if (explicit) {
      found.add(explicit[1]);
      continue;
    }
    const slug = heading[1]
      .replace(/<[^>]+>/g, '')
      .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
      .replace(/[`*_~]/g, '')
      .toLowerCase()
      .replace(/[^\p{L}\p{N}\s-]/gu, '')
      .trim()
      .replace(/\s/g, '-');
    const count = seen.get(slug) ?? 0;
    seen.set(slug, count + 1);
    found.add(count ? `${slug}-${count}` : slug);
  }
  return found;
}

const all = pages(content);
const ids = new Set(all.map(id));

// Sidebar entries: strings, { type: 'doc', id } items, and categories' pages.
const sidebars = createRequire(import.meta.url)(join(root, 'sidebars.js'));
const listed = new Set();
(function walk(item) {
  if (typeof item === 'string') listed.add(item);
  else if (Array.isArray(item)) item.forEach(walk);
  else if (item && typeof item === 'object') {
    if (item.type === 'doc' && item.id) listed.add(item.id);
    // A category's own page.
    if (item.link?.type === 'doc' && item.link.id) listed.add(item.link.id);
    if (item.items) walk(item.items);
    Object.values(item).forEach((value) => Array.isArray(value) && value.forEach(walk));
  }
})(sidebars);
for (const entry of listed) if (!ids.has(entry)) problems.push(`docs/sidebars.js lists "${entry}", but there is no docs/content/${entry}.md`);
for (const page of ids) if (!listed.has(page)) problems.push(`docs/content/${page}.md is not in docs/sidebars.js`);

const anchorCache = new Map();
const anchorsOf = (path) => {
  if (!anchorCache.has(path)) anchorCache.set(path, anchors(readFileSync(path, 'utf8')));
  return anchorCache.get(path);
};

for (const path of all) {
  const text = readFileSync(path, 'utf8').replace(/^(```|~~~)[\s\S]*?^\1/gm, '');
  const where = relative(process.cwd(), path);
  for (const [, target] of text.matchAll(/\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g)) {
    if (/^(https?:|mailto:)/.test(target)) continue;
    if (target.startsWith('/img/')) {
      if (!existsSync(join(root, 'static', target))) problems.push(`${where}: image ${target} is not in docs/static/img`);
      continue;
    }
    const [file, anchor] = target.split('#');
    const linked = file ? normalize(join(dirname(path), file)) : path;
    if (file && !/\.mdx?$/.test(file)) {
      problems.push(`${where}: link "${target}" should point to a .md page`);
      continue;
    }
    if (!existsSync(linked)) {
      problems.push(`${where}: link "${target}" points to a page that doesn't exist`);
      continue;
    }
    if (anchor && !anchorsOf(linked).has(anchor)) problems.push(`${where}: link "${target}": no heading #${anchor} on that page`);
  }
  // The light and dark images of a ThemedImage: sources={{ light: '/img/…', dark: '/img/…' }}.
  for (const [, src] of text.matchAll(/(?:light|dark):\s*'(\/img\/[^'\s]+)'/g)) {
    if (!existsSync(join(root, 'static', src))) problems.push(`${where}: image ${src} is not in docs/static/img`);
  }
  for (const [, src] of text.matchAll(/(?:src|srcSet)="(\/img\/[^"\s]+)"/g)) {
    if (!existsSync(join(root, 'static', src))) problems.push(`${where}: image ${src} is not in docs/static/img`);
  }
}

// Upgrade notes: every release of the newest 10 minor lines in CHANGELOG.md has
// a page, upgrade-notes/vX-Y/vX-Y-Z.md, and a row in the index's table; older
// lines have none (the changelog keeps them).
const keptLines = 10;
const released = [...readFileSync('CHANGELOG.md', 'utf8').matchAll(/^## \[(\d+)\.(\d+)\.(\d+)\]/gm)].map((m) => m.slice(1, 4).map(Number));
const lines = [...new Set(released.map(([major, minor]) => `${major}.${minor}`))]
  .sort((a, b) => b.localeCompare(a, undefined, { numeric: true }))
  .slice(0, keptLines);
const notesIndex = join(content, 'upgrade-notes', 'index.md');
const notesTable = existsSync(notesIndex) ? readFileSync(notesIndex, 'utf8') : '';
for (const [major, minor, patch] of released) {
  const page = `upgrade-notes/v${major}-${minor}/v${major}-${minor}-${patch}`;
  const kept = lines.includes(`${major}.${minor}`);
  if (kept && !ids.has(page)) problems.push(`release ${major}.${minor}.${patch} has no upgrade notes: add docs/content/${page}.md (see RELEASING.md)`);
  if (kept && !notesTable.includes(`(./v${major}-${minor}/v${major}-${minor}-${patch}.md)`)) problems.push(`docs/content/upgrade-notes/index.md has no row for ${major}.${minor}.${patch}`);
  if (!kept && ids.has(page)) problems.push(`docs/content/${page}.md is older than the last ${keptLines} minor lines: remove it, its row and its sidebar entry`);
}

// llms.txt: the docs' pages for AI tools, in the sidebar's order, from each
// page's title and description. --write makes it; otherwise it must match.
const site = 'https://docs.deaconguard.io';
const front = (page) => {
  const head = readFileSync(join(content, `${page}.md`), 'utf8').match(/^---\n([\s\S]*?)\n---/);
  const value = (key) => head?.[1].match(new RegExp(`^${key}:\\s*(.*)$`, 'm'))?.[1].trim().replace(/^(["'])(.*)\1$/, '$2') ?? '';
  return { title: value('title'), description: value('description'), slug: value('slug') };
};
const address = (page) => {
  const { slug } = front(page);
  if (slug) return site + (slug === '/' ? '/' : slug);
  return `${site}/${page.replace(/(^|\/)index$/, '')}`;
};
const llms = ['# DeaconGuard', '', '> ' + front('index').description, '',
  'DeaconGuard is free and open source (MIT): a server with a web dashboard, and an agent on each Linux or macOS machine that checks it read-only. ' +
  'AI assistants can read a DeaconGuard server with `deaconguard mcp`; see Use with AI assistants.', ''];
const entry = (page) => {
  const { title, description } = front(page);
  return `- [${title}](${address(page)})${description ? `: ${description}` : ''}`;
};
let general = [];
for (const item of sidebars.docs) {
  if (typeof item === 'string') {
    general.push(entry(item));
    continue;
  }
  if (general.length) {
    llms.push(llms.includes('## Getting started') ? '## About DeaconGuard' : '## Getting started', '', ...general, '');
    general = [];
  }
  // Upgrade notes: the index only; it links to every release's page.
  const items = item.label === 'Upgrade notes' ? ['upgrade-notes/index'] : item.items.filter((i) => typeof i === 'string');
  llms.push(`## ${item.label}`, '', ...items.map(entry), '');
}
if (general.length) llms.push('## More', '', ...general, '');
const llmsText = llms.join('\n');
const llmsPath = join(root, 'static', 'llms.txt');
if (process.argv.includes('--write')) writeFileSync(llmsPath, llmsText);
else if (!existsSync(llmsPath) || readFileSync(llmsPath, 'utf8') !== llmsText) problems.push('docs/static/llms.txt is out of date: run node scripts/check-docs.mjs --write');

if (problems.length) {
  for (const problem of problems) console.error(`::error::${problem}`);
  console.error(`${problems.length} problem(s) in docs/.`);
  process.exit(1);
}
console.log(`docs/: ${all.length} pages, all in the sidebar; links, headings and images resolve.`);
