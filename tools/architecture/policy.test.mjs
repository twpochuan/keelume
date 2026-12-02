import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { checkDeclarations, evaluateGraph } from './policy.mjs';

const allowedPackages = {
  'keelume-model': [], 'keelume-engine': ['keelume-model'], 'keelume-store': ['keelume-model'],
  'keelume-git': ['keelume-model'], 'keelume-app': ['keelume-engine', 'keelume-store', 'keelume-git', 'keelume-model'],
  'keelume-cli': ['keelume-app'],
};
const node = (id, pkg = 'keelume-engine', kind = 'production') => ({ id, package: pkg, class: kind });
const edge = (from, to) => ({ from, to });
const graph = (edges = [], nodes = [node('a'), node('b'), node('c')]) => ({ nodes, edges, allowedPackages });
const keys = result => result.violations.map(v => v.key);
const debtOf = result => ({ violations: keys(result) });

function cli(fixture) {
  const directory = mkdtempSync(join(tmpdir(), 'keelume-policy-'));
  try {
    const path = join(directory, 'fixture.json');
    writeFileSync(path, JSON.stringify(fixture));
    const run = spawnSync(process.execPath, [fileURLToPath(new URL('./policy.mjs', import.meta.url)), '--fixture', path], { encoding: 'utf8' });
    assert.equal(run.error, undefined);
    assert.equal(run.signal, null);
    return { status: run.status, result: JSON.parse(run.stdout) };
  } finally { rmSync(directory, { recursive: true, force: true }); }
}

test('legal DAG and same-owner references pass through the executable CLI', () => {
  const fixture = graph([edge('a', 'a'), edge('a', 'b'), edge('b', 'c')]);
  assert.deepEqual(evaluateGraph(fixture), { violations: [], newViolations: [], pass: true, sccs: [] });
  assert.equal(cli(fixture).status, 0);
});

for (const [label, edges, expected] of [
  ['two', [edge('a', 'b'), edge('b', 'a')], ['cycle-edge:a>b', 'cycle-edge:b>a']],
  ['three', [edge('a', 'b'), edge('b', 'c'), edge('c', 'a')], ['cycle-edge:a>b', 'cycle-edge:b>c', 'cycle-edge:c>a']],
]) test(`${label}-owner SCC fails with every internal edge retained`, () => {
  const fixture = graph(edges);
  const result = evaluateGraph(fixture);
  assert.equal(result.pass, false);
  assert.deepEqual(keys(result), expected);
  assert.deepEqual(result.sccs, [label === 'two' ? ['a', 'b'] : ['a', 'b', 'c']]);
  assert.equal(cli(fixture).status, 1);
});

test('exact cycle debt may remain or shrink but cannot absorb a new chord or SCC', () => {
  const edges = [edge('a', 'b'), edge('b', 'c'), edge('c', 'a')];
  const baseline = evaluateGraph(graph(edges));
  const debt = debtOf(baseline);
  assert.equal(evaluateGraph({ ...graph(edges), debt }).pass, true);
  assert.equal(evaluateGraph({ ...graph(edges.slice(0, 2)), debt }).pass, true);
  const chord = evaluateGraph({ ...graph([...edges, edge('a', 'c')]), debt });
  assert.deepEqual(chord.newViolations.map(v => v.key), ['cycle-edge:a>c']);
  const separate = graph([...edges, edge('d', 'e'), edge('e', 'd')], ['a', 'b', 'c', 'd', 'e'].map(id => node(id)));
  assert.equal(evaluateGraph({ ...separate, debt }).pass, false);
  assert.equal(cli({ ...graph([...edges, edge('a', 'c')]), debt }).status, 1);
});

test('package allowlist and exact forbidden owner rules are independent of acyclicity', () => {
  const fixture = graph([edge('e', 'm'), edge('e', 's')], [node('e'), node('m', 'keelume-model'), node('s', 'keelume-store')]);
  assert.deepEqual(keys(evaluateGraph(fixture)), ['package-edge:e>s']);
  const forbidden = { ...graph([edge('a', 'b')]), forbiddenOwnerEdges: [edge('a', 'b')] };
  assert.deepEqual(keys(evaluateGraph(forbidden)), ['forbidden-edge:a>b']);
  assert.equal(cli(forbidden).status, 1);
  const debt = debtOf(evaluateGraph(fixture));
  assert.equal(evaluateGraph({ ...fixture, debt }).pass, true);
  assert.equal(evaluateGraph({ ...fixture, edges: [], debt }).pass, true);
});

test('production cannot enter a test adapter or tool; adapters can depend on production', () => {
  const nodes = [node('p'), node('t', 'keelume-engine', 'test-adapter'), node('x', 'xtask', 'tool')];
  assert.equal(evaluateGraph(graph([edge('t', 'p'), edge('x', 'p')], nodes)).pass, true);
  const fixture = graph([edge('p', 't'), edge('p', 'x')], nodes);
  assert.deepEqual(keys(evaluateGraph(fixture)), ['adapter-edge:p>t', 'tool-edge:p>x']);
  assert.equal(cli(fixture).status, 1);
});

test('allowlisted inter-package edges still cannot legalize a cycle', () => {
  const fixture = { ...graph([edge('a', 'b'), edge('b', 'a')], [node('a', 'one'), node('b', 'two')]),
    allowedPackages: { one: ['two'], two: ['one'] } };
  assert.deepEqual(keys(evaluateGraph(fixture)), ['cycle-edge:a>b', 'cycle-edge:b>a']);
});

test('duplicate edges and input permutations have deterministic results', () => {
  const fixture = graph([edge('a', 'b'), edge('b', 'a')]);
  const before = structuredClone(fixture);
  const expected = evaluateGraph(fixture);
  assert.deepEqual(evaluateGraph({ ...fixture, nodes: [...fixture.nodes].reverse(),
    edges: [...fixture.edges].reverse().concat(fixture.edges) }), expected);
  assert.deepEqual(fixture, before);
});

for (const [label, mutate] of [
  ['missing nodes', x => { delete x.nodes; }],
  ['empty nodes', x => { x.nodes = []; }],
  ['missing edges', x => { delete x.edges; }],
  ['duplicate nodes', x => { x.nodes.push(node('a')); }],
  ['missing node class', x => { delete x.nodes[0].class; }],
  ['missing node package', x => { delete x.nodes[0].package; }],
  ['unknown endpoint', x => { x.edges = [edge('a', 'missing')]; }],
  ['unknown production package', x => { x.nodes[0].package = 'unknown'; }],
  ['missing policy', x => { delete x.allowedPackages; }],
  ['malformed policy', x => { x.allowedPackages = { 'keelume-engine': '*' }; }],
  ['duplicate forbidden rule', x => { x.forbiddenOwnerEdges = [edge('a', 'b'), edge('a', 'b')]; }],
]) test(`${label} fails and cannot be suppressed by a copied debt key`, () => {
  const fixture = structuredClone(graph()); mutate(fixture);
  const failure = evaluateGraph(fixture);
  assert.equal(failure.pass, false);
  assert.equal(failure.violations[0].kind, 'invalid-input');
  const suppressed = { ...fixture, debt: debtOf(failure) };
  assert.equal(evaluateGraph(suppressed).pass, false);
  assert.equal(cli(suppressed).status, 1);
});

const cargoPackage = (name, dependencies = []) => ({ name, id: `path+file:///fixture/${name}#0.1.0`,
  manifest_path: `/fixture/${name}/Cargo.toml`, source: null, dependencies });
const dependency = (name, extra = {}) => ({ name, path: `/fixture/${name}`, source: null,
  kind: null, target: null, rename: null, optional: false, ...extra });
const declarations = dependencies => ({
  packages: [cargoPackage('keelume-engine', dependencies), cargoPackage('keelume-model'),
    cargoPackage('keelume-store'), cargoPackage('harness')],
  classes: { 'keelume-engine': 'production', 'keelume-model': 'production', 'keelume-store': 'production', harness: 'test-adapter' },
  allowedPackages,
});

for (const [label, variant] of [
  ['normal', {}], ['dev', { kind: 'dev' }], ['build', { kind: 'build' }],
  ['inactive target', { target: 'cfg(target_os = "windows")' }],
  ['renamed', { rename: 'innocent_alias' }], ['optional', { optional: true }],
]) test(`${label} forbidden Cargo declaration uses the actual package identity`, () => {
  const fixture = declarations([dependency('keelume-store', variant)]);
  const result = checkDeclarations(fixture);
  assert.equal(result.pass, false);
  assert.equal(result.violations.length, 1);
  assert.equal(result.violations[0].kind, 'declaration-package-edge');
  assert.equal(result.violations[0].to, 'keelume-store');
  assert.equal(cli(fixture).status, 1);
});

test('legal Cargo DAG allows a renamed model and a registry dependency sharing a local name', () => {
  const fixture = declarations([dependency('keelume-model', { rename: 'model_alias' }),
    dependency('keelume-store', { source: 'registry+https://example.invalid/index', path: undefined })]);
  assert.equal(checkDeclarations(fixture).pass, true);
  assert.equal(cli(fixture).status, 0);
});

test('Cargo adapter entry is forbidden even for inactive optional dev dependencies', () => {
  const fixture = declarations([dependency('harness', { kind: 'dev', optional: true, target: 'cfg(windows)' })]);
  assert.equal(checkDeclarations(fixture).violations[0].kind, 'declaration-adapter-edge');
  assert.equal(cli(fixture).status, 1);
});

test('declaration debt is precise to kind, target, rename and optional state', () => {
  const fixture = declarations([dependency('keelume-store')]);
  const debt = debtOf(checkDeclarations(fixture));
  assert.equal(checkDeclarations({ ...fixture, debt }).pass, true);
  assert.equal(checkDeclarations({ ...declarations([]), debt }).pass, true);
  for (const variant of [{ kind: 'dev' }, { kind: 'build' }, { target: 'cfg(windows)' }, { rename: 'alias' }, { optional: true }]) {
    const changed = { ...declarations([dependency('keelume-store'), dependency('keelume-store', variant)]), debt };
    assert.equal(checkDeclarations(changed).newViolations.length, 1);
    assert.equal(cli(changed).status, 1);
  }
});

test('Cargo cycle debt retains each internal declaration variant', () => {
  const fixture = declarations([dependency('keelume-store')]);
  fixture.packages[2].dependencies = [dependency('keelume-engine', { kind: 'build' })];
  const result = checkDeclarations(fixture);
  assert.deepEqual(result.sccs, [['keelume-engine', 'keelume-store']]);
  assert.equal(result.violations.filter(v => v.kind === 'declaration-cycle-edge').length, 2);
  assert.equal(checkDeclarations({ ...fixture, debt: debtOf(result) }).pass, true);
  fixture.packages[0].dependencies.push(dependency('keelume-store', { kind: 'dev' }));
  assert.equal(checkDeclarations({ ...fixture, debt: debtOf(result) }).pass, false);
});

for (const [label, mutate] of [
  ['unclassified package', x => { delete x.classes.harness; }],
  ['duplicate package', x => { x.packages.push(x.packages[0]); }],
  ['mismatched dependency name and path', x => { x.packages[0].dependencies[0].name = 'keelume-model'; }],
  ['missing local dependency path', x => { delete x.packages[0].dependencies[0].path; }],
  ['unknown local dependency without path', x => {
    x.packages[0].dependencies[0].name = 'unknown'; delete x.packages[0].dependencies[0].path;
  }],
  ['unresolved local path', x => { x.packages[0].dependencies[0].path = '/fixture/unmapped'; }],
  ['missing dependencies inventory', x => { delete x.packages[0].dependencies; }],
]) test(`Cargo ${label} fails closed regardless of debt`, () => {
  const fixture = declarations([dependency('keelume-store')]); mutate(fixture);
  const failure = checkDeclarations(fixture);
  assert.equal(failure.violations[0].kind, 'invalid-input');
  const suppressed = { ...fixture, debt: debtOf(failure) };
  assert.equal(checkDeclarations(suppressed).pass, false);
  assert.equal(cli(suppressed).status, 1);
});
