import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(fileURLToPath(new URL('.', import.meta.url)), '..');
const check = process.argv.includes('--check');
const walk = (d) => readdirSync(d).flatMap((n) => (statSync(join(d, n)).isDirectory() ? walk(join(d, n)) : [join(d, n)]));

const entries = walk(join(root, 'advisories'))
  .filter((f) => f.endsWith('.json'))
  .map((f) => ({ path: relative(root, f).split(sep).join('/'), a: JSON.parse(readFileSync(f, 'utf8')) }));
const reported = (a) => a.database_specific?.source_published ?? a.published;
entries.sort((x, y) => reported(y.a).localeCompare(reported(x.a)) || x.a.affected[0].package.name.localeCompare(y.a.affected[0].package.name));

const versionsOf = (p) => {
  if (p.versions?.length) return p.versions.join(', ');
  return p.ranges.map((r) => {
    const parts = [];
    let from;
    for (const e of r.events) {
      if ('introduced' in e) from = e.introduced;
      else if ('fixed' in e) { parts.push(from === '0' ? `< ${e.fixed}` : `>= ${from}, < ${e.fixed}`); from = undefined; }
      else if ('last_affected' in e) { parts.push(from === '0' ? `<= ${e.last_affected}` : `${from} to ${e.last_affected}`); from = undefined; }
    }
    if (from !== undefined) parts.push(from === '0' ? 'all versions' : `>= ${from}`);
    return parts.join(', ');
  }).join('; ');
};
const linkOf = (id) => (id.startsWith('GHSA-') ? `https://github.com/advisories/${id}` : `https://osv.dev/vulnerability/${id}`);
const upstreamOf = (a) => {
  const ids = [...(a.aliases ?? []), ...(a.related ?? [])];
  const pick = [ids.find((x) => x.startsWith('MAL-')), ids.find((x) => x.startsWith('GHSA-')), ids.find((x) => x.startsWith('PYSEC-'))].filter(Boolean);
  return (pick.length ? pick : ids.slice(0, 1)).map((x) => `[${x}](${linkOf(x)})`).join(' ');
};

const sections = [['mcp-server', 'MCP servers'], ['skill-dependency', 'Skill dependencies'], ['agent-framework', 'Agent frameworks and SDKs']];
const row = ({ path, a }) => {
  const p = a.affected[0];
  return `| \`${p.package.name}\` | ${p.package.ecosystem} | ${versionsOf(p)} | ${reported(a).slice(0, 10)} | ${upstreamOf(a)} | [${a.id}](${path}) |`;
};
const counts = sections.map(([c]) => `${entries.filter((e) => e.a.database_specific.category === c).length} ${c}`).join(', ');
const table = [
  `${entries.length} advisories: ${counts}.`,
  ...sections.flatMap(([c, title]) => {
    const list = entries.filter((e) => e.a.database_specific.category === c);
    return list.length ? ['', `### ${title}`, '', '| Package | Ecosystem | Malicious versions | Reported | Upstream | ID |', '|---|---|---|---|---|---|', ...list.map(row)] : [];
  }),
].join('\n');

const readmePath = join(root, 'README.md');
const readme = readFileSync(readmePath, 'utf8').replace(/\r\n/g, '\n');
const head = '## Advisories\n';
const start = readme.indexOf(head);
if (start < 0) { console.error('x README.md has no "## Advisories" section'); process.exit(1); }
const next = readme.indexOf('\n## ', start + head.length);
const nextReadme = `${readme.slice(0, start + head.length)}\n${table}\n${next < 0 ? '' : readme.slice(next)}`;
const allPath = join(root, 'all.json');
const nextAll = `${JSON.stringify(entries.map((e) => e.a), null, 2)}\n`;

if (check) {
  const stale = [];
  if (nextReadme !== readme) stale.push('README.md');
  if (!existsSync(allPath) || readFileSync(allPath, 'utf8').replace(/\r\n/g, '\n') !== nextAll) stale.push('all.json');
  if (stale.length) { console.error(`x ${stale.join(' and ')} out of date: run node scripts/index.mjs`); process.exit(1); }
  console.log(`ok: README.md and all.json list ${entries.length} advisories`);
} else {
  writeFileSync(readmePath, nextReadme);
  writeFileSync(allPath, nextAll);
  console.log(`wrote README.md and all.json: ${entries.length} advisories`);
}
