#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 刘天赫
//
// cargo-manifest.cjs — zero-dependency Cargo.toml / Cargo.lock inventory.
//
// Scope (WP1 + WP2 only):
//   - parse a deliberately small, Cargo-shaped TOML subset;
//   - read dependencies, dev-dependencies, build-dependencies and the same
//     tables under target.*;
//   - apply the minimal `workspace = true` inheritance rule;
//   - read Cargo.lock [[package]] name/version only, with no graph.
//
// Not in scope: crate -> algorithm mapping, source scanning, CLI integration.

'use strict';

const fs = require('node:fs');
const path = require('node:path');

const SKIP_DIRS = new Set(['.git', 'node_modules', 'target', 'dist', 'build', 'coverage', '.cache']);

const DEP_SECTIONS = new Map([
  ['dependencies', 'normal'],
  ['dev-dependencies', 'dev'],
  ['build-dependencies', 'build'],
]);

class TomlParseError extends Error {
  constructor(message, source, index) {
    const before = source.slice(0, index);
    const line = before.split('\n').length;
    const col = index - before.lastIndexOf('\n');
    super(`${message} at ${line}:${col}`);
    this.name = 'TomlParseError';
    this.index = index;
    this.line = line;
    this.column = col;
  }
}

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function asObject(value) {
  return isObject(value) ? value : {};
}

function asArray(value) {
  return Array.isArray(value) ? value : [];
}

function setPath(root, parts, value) {
  let node = root;
  for (let i = 0; i < parts.length - 1; i += 1) {
    const key = parts[i];
    if (node[key] === undefined) node[key] = {};
    if (!isObject(node[key])) throw new Error(`key "${parts.slice(0, i + 1).join('.')}" is not a table`);
    node = node[key];
  }
  const last = parts[parts.length - 1];
  if (Object.prototype.hasOwnProperty.call(node, last)) {
    throw new Error(`duplicate key "${parts.join('.')}"`);
  }
  node[last] = value;
}

class TomlParser {
  constructor(text) {
    this.source = String(text).replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n');
    this.i = 0;
    this.n = this.source.length;
    this.root = {};
    this.current = this.root;
  }

  error(message) {
    throw new TomlParseError(message, this.source, this.i);
  }

  peek(offset = 0) {
    return this.source[this.i + offset];
  }

  eof() {
    return this.i >= this.n;
  }

  skipSpaces() {
    while (!this.eof() && (this.peek() === ' ' || this.peek() === '\t')) this.i += 1;
  }

  skipComment() {
    if (this.peek() !== '#') return;
    while (!this.eof() && this.peek() !== '\n') this.i += 1;
  }

  skipBlank() {
    while (!this.eof()) {
      const c = this.peek();
      if (c === ' ' || c === '\t' || c === '\n' || c === '\r') {
        this.i += 1;
      } else if (c === '#') {
        this.skipComment();
      } else {
        break;
      }
    }
  }

  finishLine() {
    this.skipSpaces();
    this.skipComment();
    if (this.eof()) return;
    if (this.peek() === '\n') {
      this.i += 1;
      return;
    }
    this.error('expected end of line');
  }

  parseDocument() {
    this.skipBlank();
    while (!this.eof()) {
      if (this.peek() === '[') this.parseTableHeader();
      else this.parseAssignment(this.current);
      this.finishLine();
      this.skipBlank();
    }
    return this.root;
  }

  parseTableHeader() {
    this.i += 1; // [
    let isArray = false;
    if (this.peek() === '[') {
      isArray = true;
      this.i += 1;
    }
    this.skipSpaces();
    const parts = this.parseKeyPath();
    this.skipSpaces();
    if (isArray) {
      if (this.peek() !== ']' || this.peek(1) !== ']') this.error('expected "]]"');
      this.i += 2;
    } else {
      if (this.peek() !== ']') this.error('expected "]"');
      this.i += 1;
    }

    let node = this.root;
    for (let i = 0; i < parts.length - 1; i += 1) {
      const key = parts[i];
      if (node[key] === undefined) node[key] = {};
      if (!isObject(node[key])) this.error(`key "${parts.slice(0, i + 1).join('.')}" is not a table`);
      node = node[key];
    }
    const last = parts[parts.length - 1];
    if (isArray) {
      if (node[last] === undefined) node[last] = [];
      if (!Array.isArray(node[last])) this.error(`key "${parts.join('.')}" is not an array of tables`);
      const entry = {};
      node[last].push(entry);
      this.current = entry;
    } else {
      if (node[last] === undefined) node[last] = {};
      if (!isObject(node[last])) this.error(`key "${parts.join('.')}" is not a table`);
      this.current = node[last];
    }
  }

  parseAssignment(target) {
    const parts = this.parseKeyPath();
    this.skipSpaces();
    if (this.peek() !== '=') this.error('expected "="');
    this.i += 1;
    this.skipSpaces();
    const value = this.parseValue();
    try {
      setPath(target, parts, value);
    } catch (err) {
      this.error(err.message);
    }
  }

  parseKeyPath() {
    const parts = [];
    this.skipSpaces();
    while (!this.eof()) {
      const part = this.parseKeySegment();
      parts.push(part);
      this.skipSpaces();
      if (this.peek() !== '.') break;
      this.i += 1;
      this.skipSpaces();
    }
    if (parts.length === 0) this.error('expected a key');
    return parts;
  }

  parseKeySegment() {
    const c = this.peek();
    if (c === '"') return this.parseBasicString(false);
    if (c === "'") return this.parseLiteralString(false);
    const start = this.i;
    while (!this.eof() && /[A-Za-z0-9_-]/.test(this.peek())) this.i += 1;
    if (this.i === start) this.error('expected a key segment');
    return this.source.slice(start, this.i);
  }

  parseValue() {
    this.skipSpaces();
    const c = this.peek();
    if (c === '"') return this.parseBasicString(true);
    if (c === "'") return this.parseLiteralString(true);
    if (c === '[') return this.parseArray();
    if (c === '{') return this.parseInlineTable();
    return this.parseBareValue();
  }

  parseArray() {
    this.i += 1; // [
    const out = [];
    this.skipBlank();
    if (this.peek() === ']') {
      this.i += 1;
      return out;
    }
    while (true) {
      out.push(this.parseValue());
      this.skipBlank();
      if (this.peek() === ',') {
        this.i += 1;
        this.skipBlank();
        if (this.peek() === ']') {
          this.i += 1;
          return out;
        }
        continue;
      }
      if (this.peek() === ']') {
        this.i += 1;
        return out;
      }
      this.error('expected "," or "]" in array');
    }
  }

  parseInlineTable() {
    this.i += 1; // {
    const out = {};
    this.skipBlank();
    if (this.peek() === '}') {
      this.i += 1;
      return out;
    }
    while (true) {
      const parts = this.parseKeyPath();
      this.skipSpaces();
      if (this.peek() !== '=') this.error('expected "=" in inline table');
      this.i += 1;
      this.skipSpaces();
      const value = this.parseValue();
      try {
        setPath(out, parts, value);
      } catch (err) {
        this.error(err.message);
      }
      this.skipBlank();
      if (this.peek() === ',') {
        this.i += 1;
        this.skipBlank();
        continue;
      }
      if (this.peek() === '}') {
        this.i += 1;
        return out;
      }
      this.error('expected "," or "}" in inline table');
    }
  }

  parseBareValue() {
    const start = this.i;
    while (!this.eof() && !/[\s,\]}#]/.test(this.peek())) this.i += 1;
    const token = this.source.slice(start, this.i);
    if (!token) this.error('expected a value');
    if (token === 'true') return true;
    if (token === 'false') return false;
    if (/^[+-]?\d[\d_]*$/.test(token)) {
      const value = Number(token.replace(/_/g, ''));
      return Number.isSafeInteger(value) ? value : token.replace(/_/g, '');
    }
    if (/^[+-]?(?:\d[\d_]*)?\.\d[\d_]*(?:[eE][+-]?\d+)?$/.test(token)
        || /^[+-]?\d[\d_]*(?:[eE][+-]?\d+)$/.test(token)) {
      return Number(token.replace(/_/g, ''));
    }
    // Dates and other Cargo values are kept as strings; this parser is not a
    // general TOML implementation and rejects rather than guesses at structure.
    return token;
  }

  parseBasicString(allowMultiline) {
    if (this.peek() === '"' && this.peek(1) === '"' && this.peek(2) === '"') {
      if (!allowMultiline) this.error('multiline strings are not valid keys');
      this.i += 3;
      if (this.peek() === '\n') this.i += 1;
      let out = '';
      while (!this.eof()) {
        if (this.peek() === '"' && this.peek(1) === '"' && this.peek(2) === '"') {
          this.i += 3;
          return out;
        }
        if (this.peek() === '\\') {
          this.i += 1;
          if (this.peek() === '\n') {
            this.i += 1;
            while (!this.eof() && /[ \t\n]/.test(this.peek())) this.i += 1;
            continue;
          }
          out += this.parseEscape();
          continue;
        }
        out += this.peek();
        this.i += 1;
      }
      this.error('unterminated multiline string');
    }

    this.i += 1; // "
    let out = '';
    while (!this.eof()) {
      const c = this.peek();
      if (c === '"') {
        this.i += 1;
        return out;
      }
      if (c === '\n') this.error('newline in single-line string');
      if (c === '\\') {
        this.i += 1;
        out += this.parseEscape();
      } else {
        out += c;
        this.i += 1;
      }
    }
    this.error('unterminated string');
  }

  parseLiteralString(allowMultiline) {
    if (this.peek() === "'" && this.peek(1) === "'" && this.peek(2) === "'") {
      if (!allowMultiline) this.error('multiline strings are not valid keys');
      this.i += 3;
      if (this.peek() === '\n') this.i += 1;
      const start = this.i;
      while (!this.eof()) {
        if (this.peek() === "'" && this.peek(1) === "'" && this.peek(2) === "'") {
          const out = this.source.slice(start, this.i);
          this.i += 3;
          return out;
        }
        this.i += 1;
      }
      this.error('unterminated multiline literal string');
    }

    this.i += 1; // '
    const start = this.i;
    while (!this.eof()) {
      if (this.peek() === "'") {
        const out = this.source.slice(start, this.i);
        this.i += 1;
        return out;
      }
      if (this.peek() === '\n') this.error('newline in single-line literal string');
      this.i += 1;
    }
    this.error('unterminated literal string');
  }

  parseEscape() {
    const c = this.peek();
    const simple = { b: '\b', t: '\t', n: '\n', f: '\f', r: '\r', '"': '"', '\\': '\\' };
    if (Object.prototype.hasOwnProperty.call(simple, c)) {
      this.i += 1;
      return simple[c];
    }
    if (c === 'u' || c === 'U') {
      const width = c === 'u' ? 4 : 8;
      this.i += 1;
      const hex = this.source.slice(this.i, this.i + width);
      if (!new RegExp(`^[0-9A-Fa-f]{${width}}$`).test(hex)) this.error('invalid unicode escape');
      const code = Number.parseInt(hex, 16);
      if (code > 0x10ffff) this.error('unicode escape out of range');
      this.i += width;
      return String.fromCodePoint(code);
    }
    this.error('invalid escape sequence');
  }
}

function parseToml(text) {
  return new TomlParser(text).parseDocument();
}

function normalizeDependency(name, spec, scope, target, manifestPath) {
  let version = null;
  let packageName = name;
  let pathValue = null;
  let git = null;
  let registry = null;
  let branch = null;
  let tag = null;
  let rev = null;
  let features = [];
  let defaultFeatures = null;
  let optional = false;
  let workspace = false;

  if (typeof spec === 'string') {
    version = spec;
  } else if (isObject(spec)) {
    if (typeof spec.version === 'string') version = spec.version;
    if (typeof spec.package === 'string') packageName = spec.package;
    if (typeof spec.path === 'string') pathValue = spec.path;
    if (typeof spec.git === 'string') git = spec.git;
    if (typeof spec.registry === 'string') registry = spec.registry;
    if (typeof spec.branch === 'string') branch = spec.branch;
    if (typeof spec.tag === 'string') tag = spec.tag;
    if (typeof spec.rev === 'string') rev = spec.rev;
    if (Array.isArray(spec.features)) features = spec.features.filter((v) => typeof v === 'string');
    if (typeof spec['default-features'] === 'boolean') defaultFeatures = spec['default-features'];
    else if (typeof spec.default_features === 'boolean') defaultFeatures = spec.default_features;
    if (typeof spec.optional === 'boolean') optional = spec.optional;
    if (spec.workspace === true) workspace = true;
  } else {
    throw new Error(`dependency "${name}" must be a string or a table`);
  }

  return {
    name,
    package: packageName,
    version,
    path: pathValue,
    git,
    registry,
    branch,
    tag,
    rev,
    features,
    defaultFeatures,
    optional,
    workspace,
    scope,
    target,
    manifest: manifestPath,
    workspaceInherited: false,
    workspaceSource: null,
  };
}

function collectDependencySections(table, out, scope, target, manifestPath) {
  for (const [sectionName, sectionScope] of DEP_SECTIONS) {
    const section = table[sectionName];
    if (section === undefined) continue;
    if (!isObject(section)) throw new Error(`[${sectionName}] must be a table`);
    for (const [name, spec] of Object.entries(section)) {
      out.push(normalizeDependency(name, spec, sectionScope || scope, target, manifestPath));
    }
  }
}

function parseCargoManifest(text, options = {}) {
  const manifestPath = options.manifestPath || 'Cargo.toml';
  const doc = parseToml(text);
  const deps = [];

  collectDependencySections(doc, deps, 'normal', null, manifestPath);

  const targetTable = doc.target;
  if (targetTable !== undefined) {
    if (!isObject(targetTable)) throw new Error('[target] must be a table');
    for (const [targetName, targetValue] of Object.entries(targetTable)) {
      if (!isObject(targetValue)) continue;
      collectDependencySections(targetValue, deps, 'normal', targetName, manifestPath);
    }
  }

  const pkg = asObject(doc.package);
  const workspace = asObject(doc.workspace);
  return {
    path: manifestPath,
    package: pkg.name || pkg.version
      ? { name: typeof pkg.name === 'string' ? pkg.name : null, version: typeof pkg.version === 'string' ? pkg.version : null }
      : null,
    workspace: isObject(doc.workspace),
    workspaceDependencies: asObject(workspace.dependencies),
    dependencies: deps,
  };
}

function parseCargoLock(text) {
  const doc = parseToml(text);
  const raw = doc.package;
  const entries = Array.isArray(raw) ? raw : (isObject(raw) ? [raw] : []);
  const packages = [];
  const warnings = [];
  entries.forEach((entry, index) => {
    if (!isObject(entry)) {
      warnings.push(`Skipped malformed package entry at index ${index}: not a table`);
      return;
    }
    const hasName = typeof entry.name === 'string' && entry.name.length > 0;
    const hasVersion = typeof entry.version === 'string' && entry.version.length > 0;
    if (!hasName || !hasVersion) {
      const missing = [];
      if (!hasName) missing.push('name');
      if (!hasVersion) missing.push('version');
      warnings.push(`Skipped malformed package entry at index ${index}: missing ${missing.join('/')}`);
      return;
    }
    packages.push({ name: entry.name, version: entry.version });
  });
  if (raw !== undefined && !Array.isArray(raw) && !isObject(raw)) {
    warnings.push('Cargo.lock: [package] is not an array of tables');
  }
  return { packages, warnings };
}

function resolveWorkspaceInheritance(manifest, workspaceManifest, warnings) {
  if (!workspaceManifest) {
    for (const dep of manifest.dependencies) {
      if (!dep.workspace) continue;
      dep.workspaceInherited = false;
      warnings.push(`${manifest.path}: dependency "${dep.name}" sets workspace = true but no workspace root was found`);
    }
    return;
  }

  const inheritedDeps = workspaceManifest.workspaceDependencies || {};
  for (const dep of manifest.dependencies) {
    if (!dep.workspace) continue;
    const base = inheritedDeps[dep.name];
    if (base === undefined) {
      warnings.push(`${manifest.path}: dependency "${dep.name}" sets workspace = true but ${workspaceManifest.path} has no [workspace.dependencies] entry`);
      continue;
    }
    const inherited = normalizeDependency(dep.name, base, dep.scope, dep.target, workspaceManifest.path);
    dep.version = dep.version || inherited.version;
    dep.package = dep.package !== dep.name ? dep.package : inherited.package;
    dep.path = dep.path || inherited.path;
    dep.git = dep.git || inherited.git;
    dep.registry = dep.registry || inherited.registry;
    dep.branch = dep.branch || inherited.branch;
    dep.tag = dep.tag || inherited.tag;
    dep.rev = dep.rev || inherited.rev;
    dep.features = Array.from(new Set([...inherited.features, ...dep.features]));
    if (dep.defaultFeatures === null) dep.defaultFeatures = inherited.defaultFeatures;
    dep.optional = dep.optional || inherited.optional;
    dep.workspaceInherited = true;
    dep.workspaceSource = workspaceManifest.path;
  }
}

function walkCargoFiles(dir, root, manifests, lockfiles, warnings) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch (err) {
    warnings.push(`${path.relative(root, dir) || '.'}: cannot read directory (${err.message})`);
    return;
  }
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walkCargoFiles(full, root, manifests, lockfiles, warnings);
      continue;
    }
    if (!entry.isFile()) continue;
    if (entry.name === 'Cargo.toml') {
      const rel = path.relative(root, full).split(path.sep).join('/');
      try {
        const manifest = parseCargoManifest(fs.readFileSync(full, 'utf8'), { manifestPath: rel });
        manifest.dir = dir;
        manifests.push(manifest);
      } catch (err) {
        warnings.push(`${rel}: ${err.message}`);
      }
    } else if (entry.name === 'Cargo.lock') {
      const rel = path.relative(root, full).split(path.sep).join('/');
      try {
        const lock = parseCargoLock(fs.readFileSync(full, 'utf8'));
        lock.path = rel;
        for (const warning of lock.warnings) {
          warnings.push(`${rel}: ${warning}`);
        }
        delete lock.warnings;
        lockfiles.push(lock);
      } catch (err) {
        warnings.push(`${rel}: ${err.message}`);
      }
    }
  }
}

function findWorkspaceManifest(manifest, byDir, root) {
  let dir = manifest.dir;
  while (dir && (dir === root || dir.startsWith(root + path.sep))) {
    const candidate = byDir.get(dir);
    if (candidate && candidate.workspace) return candidate;
    if (dir === root) break;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

function collectCargoProject(rootDir) {
  const root = path.resolve(rootDir);
  const warnings = [];
  const manifests = [];
  const lockfiles = [];
  walkCargoFiles(root, root, manifests, lockfiles, warnings);
  manifests.sort((a, b) => a.path.localeCompare(b.path));
  lockfiles.sort((a, b) => a.path.localeCompare(b.path));

  const byDir = new Map(manifests.map((m) => [m.dir, m]));
  for (const manifest of manifests) {
    resolveWorkspaceInheritance(manifest, findWorkspaceManifest(manifest, byDir, root), warnings);
  }

  const dependencies = [];
  for (const manifest of manifests) {
    for (const dep of manifest.dependencies) dependencies.push(dep);
  }

  return {
    schemaVersion: 1,
    tool: 'cargo-deps',
    generatedAt: new Date().toISOString(),
    root: path.basename(root) || root,
    manifests: manifests.map((manifest) => ({
      path: manifest.path,
      package: manifest.package,
      workspace: manifest.workspace,
      dependencies: manifest.dependencies,
    })),
    dependencies,
    lockfiles,
    warnings,
  };
}

module.exports = {
  TomlParseError,
  parseToml,
  parseCargoManifest,
  parseCargoLock,
  collectCargoProject,
  SKIP_DIRS,
};
