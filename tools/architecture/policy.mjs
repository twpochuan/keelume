import { readFileSync } from 'node:fs';
import { dirname, isAbsolute, normalize, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const classes = new Set(['production', 'test-adapter', 'tool']);
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const name = value => typeof value === 'string' && value.trim() !== '';
// Escape the key delimiters while preserving readable Rust owner identities.
const identity = value => value.replaceAll('%', '%25').replaceAll('>', '%3E');
const edgeKey = (kind, from, to) => `${kind}:${identity(from)}>${identity(to)}`;
const requireInput = (condition, message) => { if (!condition) throw new Error(message); };

function invalid(error) {
  const violation = { key: `invalid-input:${error.message}`, kind: 'invalid-input' };
  return { violations: [violation], newViolations: [violation], pass: false, sccs: [] };
}

function validatePolicy(allowedPackages, debt) {
  requireInput(record(allowedPackages), 'allowedPackages must be an object');
  for (const [pkg, allowed] of Object.entries(allowedPackages)) {
    requireInput(name(pkg) && Array.isArray(allowed) && allowed.every(name), 'invalid package allowlist');
    requireInput(new Set(allowed).size === allowed.length, `duplicate allowed package for ${pkg}`);
    requireInput(allowed.every(target => Object.hasOwn(allowedPackages, target)), `unknown allowed package for ${pkg}`);
  }
  requireInput(record(debt) && Array.isArray(debt.violations) && debt.violations.every(name), 'invalid debt');
  requireInput(new Set(debt.violations).size === debt.violations.length, 'duplicate debt key');
}

function result(violations, debt, sccs) {
  const unique = [...new Map(violations.map(v => [v.key, v])).values()]
    .sort((a, b) => a.key.localeCompare(b.key));
  const baseline = new Set(debt.violations);
  const newViolations = unique.filter(v => v.kind === 'invalid-input' || !baseline.has(v.key));
  return { violations: unique, newViolations, pass: newViolations.length === 0, sccs };
}

// Tarjan on the already-mapped owner graph; singleton owners are not cycles.
function cyclicComponents(nodes, edges) {
  const adjacency = new Map(nodes.map(n => [n.id, []]));
  for (const { from, to } of edges) adjacency.get(from).push(to);
  const indices = new Map(), low = new Map(), stack = [], stacked = new Set(), components = [];
  let index = 0;
  function visit(id) {
    indices.set(id, index); low.set(id, index++); stack.push(id); stacked.add(id);
    for (const next of adjacency.get(id)) {
      if (!indices.has(next)) {
        visit(next); low.set(id, Math.min(low.get(id), low.get(next)));
      } else if (stacked.has(next)) low.set(id, Math.min(low.get(id), indices.get(next)));
    }
    if (low.get(id) === indices.get(id)) {
      const component = [];
      let next;
      do { next = stack.pop(); stacked.delete(next); component.push(next); } while (next !== id);
      if (component.length > 1) components.push(component.sort());
    }
  }
  for (const id of [...adjacency.keys()].sort()) if (!indices.has(id)) visit(id);
  return components.sort((a, b) => a[0].localeCompare(b[0]));
}

/** Evaluate resolved owner edges. Input completeness and owner mapping belong to the caller. */
export function evaluateGraph(input) {
  try {
    requireInput(record(input), 'graph must be an object');
    const { nodes, edges, allowedPackages, forbiddenOwnerEdges = [], debt = { violations: [] } } = input;
    validatePolicy(allowedPackages, debt);
    requireInput(Array.isArray(nodes) && nodes.length > 0, 'nodes must be a nonempty array');
    requireInput(Array.isArray(edges), 'edges must be an array');
    const byId = new Map();
    for (const node of nodes) {
      requireInput(record(node) && name(node.id) && name(node.package) && classes.has(node.class), 'invalid node');
      requireInput(!byId.has(node.id), `duplicate node ${node.id}`);
      requireInput(node.class !== 'production' || Object.hasOwn(allowedPackages, node.package), `unclassified production package ${node.package}`);
      byId.set(node.id, node);
    }
    requireInput(Array.isArray(forbiddenOwnerEdges), 'forbiddenOwnerEdges must be an array');
    const forbidden = new Set();
    for (const edge of forbiddenOwnerEdges) {
      requireInput(record(edge) && name(edge.from) && name(edge.to), 'invalid forbidden owner edge');
      const key = edgeKey('forbidden-edge', edge.from, edge.to);
      requireInput(!forbidden.has(key), `duplicate forbidden owner edge ${key}`);
      forbidden.add(key);
    }
    const distinct = new Map();
    for (const edge of edges) {
      requireInput(record(edge) && name(edge.from) && name(edge.to), 'invalid edge');
      requireInput(byId.has(edge.from) && byId.has(edge.to), `unknown endpoint ${edge.from}>${edge.to}`);
      if (edge.from !== edge.to) distinct.set(edgeKey('edge', edge.from, edge.to), edge);
    }
    const graphEdges = [...distinct.values()];
    const violations = [];
    for (const { from, to } of graphEdges) {
      const source = byId.get(from), target = byId.get(to);
      const add = kind => violations.push({ key: edgeKey(kind, from, to), kind, from, to });
      if (forbidden.has(edgeKey('forbidden-edge', from, to))) add('forbidden-edge');
      if (source.class === 'production' && target.class === 'test-adapter') add('adapter-edge');
      if (source.class === 'production' && target.class === 'tool') add('tool-edge');
      if (source.class === 'production' && target.class === 'production' && source.package !== target.package
          && !allowedPackages[source.package].includes(target.package)) add('package-edge');
    }
    const sccs = cyclicComponents(nodes, graphEdges);
    const componentById = new Map();
    sccs.forEach((component, index) => component.forEach(id => componentById.set(id, index)));
    for (const { from, to } of graphEdges) {
      if (componentById.has(from) && componentById.get(from) === componentById.get(to)) {
        violations.push({ key: edgeKey('cycle-edge', from, to), kind: 'cycle-edge', from, to,
          nodes: sccs[componentById.get(from)] });
      }
    }
    return result(violations, debt, sccs);
  } catch (error) { return invalid(error); }
}

/** Check Cargo's full declarations, including dependencies inactive in the current resolve graph.
 * `packages` may be cargo metadata --no-deps packages or a full metadata inventory.
 * Every local package must have an explicit class; registry/git packages are external.
 * Keys include [kind,target,rename,optional] so a baseline cannot authorize a new variant.
 */
export function checkDeclarations(input) {
  try {
    requireInput(record(input), 'declarations must be an object');
    const { packages, classes: packageClasses, allowedPackages, debt = { violations: [] } } = input;
    validatePolicy(allowedPackages, debt);
    requireInput(Array.isArray(packages) && packages.length > 0, 'packages must be a nonempty array');
    requireInput(record(packageClasses), 'classes must be an object');
    const local = [], byName = new Map(), byPath = new Map(), ids = new Set();
    for (const pkg of packages) {
      requireInput(record(pkg) && name(pkg.name) && name(pkg.id) && name(pkg.manifest_path)
        && isAbsolute(pkg.manifest_path) && Array.isArray(pkg.dependencies), 'invalid Cargo package');
      requireInput(!ids.has(pkg.id), `duplicate package id ${pkg.id}`); ids.add(pkg.id);
      if (pkg.source != null) continue;
      requireInput(classes.has(packageClasses[pkg.name]), `unclassified local package ${pkg.name}`);
      const path = normalize(dirname(pkg.manifest_path));
      requireInput(!byName.has(pkg.name) && !byPath.has(path), `ambiguous local package ${pkg.name}`);
      byName.set(pkg.name, pkg); byPath.set(path, pkg); local.push(pkg);
    }
    requireInput(local.length > 0, 'no local packages');
    const edges = [], variants = new Map();
    for (const pkg of local) {
      for (const dependency of pkg.dependencies) {
        requireInput(record(dependency) && name(dependency.name), `invalid dependency in ${pkg.name}`);
        const kind = dependency.kind ?? 'normal';
        requireInput(['normal', 'dev', 'build'].includes(kind), `unknown dependency kind in ${pkg.name}`);
        requireInput(dependency.target == null || name(dependency.target), `invalid dependency target in ${pkg.name}`);
        requireInput(dependency.rename == null || name(dependency.rename), `invalid dependency rename in ${pkg.name}`);
        requireInput(typeof dependency.optional === 'boolean', `invalid dependency optional in ${pkg.name}`);
        let target;
        if (dependency.path != null) {
          requireInput(name(dependency.path) && isAbsolute(dependency.path), `invalid dependency path in ${pkg.name}`);
          target = byPath.get(normalize(dependency.path));
          requireInput(target && target.name === dependency.name, `unresolved local dependency ${pkg.name}>${dependency.name}`);
        } else if (dependency.source == null) {
          // Local Cargo dependency declarations carry path; accepting name alone could
          // confuse a renamed crate or a registry crate with a local responsibility.
          requireInput(false, `missing local dependency path ${pkg.name}>${dependency.name}`);
        }
        if (!target) continue;
        const from = pkg.name, to = target.name;
        const key = edgeKey('edge', from, to);
        const variant = JSON.stringify([kind, dependency.target ?? null, dependency.rename ?? null, dependency.optional]);
        if (!variants.has(key)) variants.set(key, new Set());
        variants.get(key).add(variant);
        edges.push({ from, to });
      }
    }
    const graph = evaluateGraph({ nodes: local.map(pkg => ({ id: pkg.name, package: pkg.name,
      class: packageClasses[pkg.name] })), edges, allowedPackages });
    if (graph.violations.some(v => v.kind === 'invalid-input')) return graph;
    const violations = graph.violations.flatMap(violation =>
      [...variants.get(edgeKey('edge', violation.from, violation.to))].map(variant => ({
        ...violation, key: `declaration-${violation.key}:${variant}`, kind: `declaration-${violation.kind}`,
      })));
    return result(violations, debt, graph.sccs);
  } catch (error) { return invalid(error); }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  let output;
  try {
    requireInput(process.argv.length === 4 && process.argv[2] === '--fixture', 'usage: policy.mjs --fixture <json>');
    const fixture = JSON.parse(readFileSync(process.argv[3], 'utf8'));
    output = Object.hasOwn(fixture, 'packages') ? checkDeclarations(fixture) : evaluateGraph(fixture);
  } catch (error) { output = invalid(error); }
  process.stdout.write(`${JSON.stringify(output)}\n`);
  process.exitCode = output.pass ? 0 : 1;
}
