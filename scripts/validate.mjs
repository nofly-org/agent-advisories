import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(fileURLToPath(new URL('.', import.meta.url)), '..');
const base = join(root, 'advisories');
const ecosystems = new Set(['npm', 'PyPI']);
const categories = new Set(['mcp-server', 'skill-dependency', 'agent-framework']);
const refTypes = new Set(['ADVISORY', 'ARTICLE', 'DETECTION', 'DISCUSSION', 'REPORT', 'FIX', 'INTRODUCED', 'PACKAGE', 'EVIDENCE', 'WEB']);
const timestamp = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
const upstream = /^(MAL-\d{4}-\d+|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|PYSEC-\d{4}-\d+|CVE-\d{4}-\d+)$/;
const walk = (d) => readdirSync(d).flatMap((n) => (statSync(join(d, n)).isDirectory() ? walk(join(d, n)) : [join(d, n)]));
const purlOf = (eco, name) => (eco === 'npm' ? `pkg:npm/${name.startsWith('@') ? `%40${name.slice(1)}` : name}` : `pkg:pypi/${name.toLowerCase().replace(/[._]+/g, '-')}`);

const errors = [];
const ids = new Map();
const files = walk(base);
for (const f of files) {
  const rel = relative(base, f).split(sep).join('/');
  const err = (m) => errors.push(`advisories/${rel}: ${m}`);
  if (!rel.endsWith('.json')) { err('only .json files belong here'); continue; }
  let a;
  try { a = JSON.parse(readFileSync(f, 'utf8')); } catch (e) { err(`invalid JSON: ${e.message}`); continue; }
  if (a.schema_version !== '1.6.0') err('schema_version must be 1.6.0');
  if (!/^NOFLY-\d{4}-\d{4}$/.test(a.id ?? '')) err('id must look like NOFLY-YYYY-NNNN');
  else if (ids.has(a.id)) err(`id ${a.id} is also used by ${ids.get(a.id)}`);
  else ids.set(a.id, rel);
  for (const k of ['published', 'modified']) if (!timestamp.test(a[k] ?? '')) err(`${k} must be a UTC timestamp like 2026-01-31T12:00:00Z`);
  if (timestamp.test(a.published ?? '') && timestamp.test(a.modified ?? '') && a.modified < a.published) err('modified is earlier than published');
  if (!Array.isArray(a.aliases) || !a.aliases.some((x) => upstream.test(x))) err('aliases must name at least one upstream MAL, GHSA, PYSEC or CVE id');
  else for (const x of a.aliases) if (!upstream.test(x)) err(`alias ${x} is not a MAL, GHSA, PYSEC or CVE id`);
  if (a.related !== undefined && (!Array.isArray(a.related) || a.related.some((x) => !upstream.test(x)))) err('related must list MAL, GHSA, PYSEC or CVE ids');
  if (typeof a.summary !== 'string' || !a.summary.trim() || a.summary.length > 120) err('summary must be 1 to 120 characters');
  if (typeof a.details !== 'string' || !a.details.trim()) err('details are required');
  if (!Array.isArray(a.affected) || a.affected.length !== 1) err('affected must hold exactly one package');
  else {
    const p = a.affected[0];
    const eco = p.package?.ecosystem;
    const name = p.package?.name;
    if (!ecosystems.has(eco)) err(`ecosystem must be one of ${[...ecosystems].join(', ')}`);
    if (!name) err('package name is required');
    else {
      if (rel !== `${eco}/${name}/${a.id}.json`) err(`file must be advisories/${eco}/${name}/${a.id}.json`);
      if (p.package.purl !== purlOf(eco, name)) err(`purl must be ${purlOf(eco, name)}`);
    }
    const versions = Array.isArray(p.versions) && p.versions.length > 0;
    const ranges = Array.isArray(p.ranges) && p.ranges.length > 0;
    if (!versions && !ranges) err('affected needs versions or ranges');
    if (versions && new Set(p.versions).size !== p.versions.length) err('versions repeat');
    if (ranges) for (const r of p.ranges) if (!['SEMVER', 'ECOSYSTEM'].includes(r.type) || !Array.isArray(r.events) || !('introduced' in (r.events[0] ?? {}))) err('each range needs a SEMVER or ECOSYSTEM type and must start with an introduced event');
  }
  if (!Array.isArray(a.references) || a.references.length === 0) err('at least one reference is required');
  else for (const r of a.references) {
    if (!refTypes.has(r.type)) err(`reference type ${r.type} is not an OSV type`);
    if (!/^https:\/\/\S+$/.test(r.url ?? '')) err(`reference url must start with https://: ${r.url}`);
  }
  if (!categories.has(a.database_specific?.category)) err(`database_specific.category must be one of ${[...categories].join(', ')}`);
}
if (errors.length) {
  for (const e of errors) console.error(`x ${e}`);
  process.exit(1);
}
console.log(`ok: ${files.length} advisories`);
