// Compiles every page in docs/content as MDX. check-docs.mjs reads the pages
// as text, so it can't see one that won't build: 1.45.0's Docker host page
// passed it and then stopped the website's build.
//
//   npm ci --prefix scripts/mdx && npm run check --prefix scripts/mdx
//
// Pass files to check only those.
import { compile } from '@mdx-js/mdx';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import remarkDirective from 'remark-directive';
import remarkGfm from 'remark-gfm';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const content = join(root, 'docs/content');

const pages = process.argv.length > 2
  ? process.argv.slice(2).map((file) => resolve(file))
  : readdirSync(content, { recursive: true }).filter((file) => /\.mdx?$/.test(file)).sort().map((file) => join(content, file));

if (pages.length === 0) {
  console.error('no pages found in docs/content');
  process.exit(1);
}

let failed = 0;
for (const page of pages) {
  // The front matter becomes blank lines, so line numbers match the file.
  const source = readFileSync(page, 'utf8').replace(/^---\n[\s\S]*?\n---\n/, (front) => front.replace(/[^\n]/g, ''));
  try {
    await compile(source, { format: 'mdx', remarkPlugins: [remarkGfm, remarkDirective] });
  } catch (error) {
    failed++;
    const name = relative(root, page);
    const line = error.line ?? error.place?.line ?? error.place?.start?.line ?? 1;
    console.error(`${name}:${line}: ${error.reason ?? error.message}`);
    if (process.env.GITHUB_ACTIONS) console.log(`::error file=${name},line=${line}::doesn't compile as MDX`);
  }
}
if (failed) {
  console.error(`${failed} of ${pages.length} pages don't compile; the website's build would fail.`);
  process.exit(1);
}
console.log(`docs/: ${pages.length} pages compile as MDX.`);
