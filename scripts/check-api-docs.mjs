/**
 * Checks docs/API.md against the exports of src/index.ts. Run: node scripts/check-api-docs.mjs
 *
 * Fails when an export has no entry, an entry names no export or appears twice, a declaration in the
 * document differs from what TypeScript emits for it, or an entry has no valid Throws or Scheme line.
 * Signatures are compared word for word, so a changed parameter needs a changed entry.
 */
import console from 'node:console';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';

import ts from 'typescript';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const SCHEMES = new Set(['3', '1', '1 and 3', 'none']);

/** Every export of src/index.ts: name to its declaration as `tsc` emits it, without comments. */
export function exportedDeclarations() {
  const config = ts.parseJsonConfigFileContent(ts.readConfigFile(resolve(root, 'tsconfig.json'), ts.sys.readFile).config, ts.sys, root);
  const entry = resolve(root, 'src/index.ts');
  const source = ts.createProgram([entry], config.options);
  const emitted = new Map();
  const options = { ...config.options, noEmit: false, declaration: true, emitDeclarationOnly: true, declarationMap: false, sourceMap: false, removeComments: true };

  ts.createProgram([entry], options).emit(undefined, (file, text) => {
    const tree = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);

    for (const statement of tree.statements) {
      const names = ts.isVariableStatement(statement) ? statement.declarationList.declarations.map((d) => d.name.getText(tree)) : statement.name ? [statement.name.getText(tree)] : [];

      for (const name of names) {
        const key = `${file.replace(/^.*\//, '').replace('.d.ts', '')}:${name}`;
        const code = statement.getText(tree).replace(/^export (declare )?/, '');

        emitted.set(key, emitted.has(key) ? `${emitted.get(key)}\n${code}` : code);
      }
    }
  }, undefined, true);

  const checker = source.getTypeChecker();
  const out = new Map();

  for (const exported of checker.getExportsOfModule(checker.getSymbolAtLocation(source.getSourceFile(entry)))) {
    const symbol = exported.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(exported) : exported;
    const module = symbol.declarations[0].getSourceFile().fileName.replace(/^.*\//, '').replace('.ts', '');
    const declaration = emitted.get(`${module}:${symbol.name}`);

    if (declaration === undefined) throw new Error(`no emitted declaration for ${exported.name}`);

    out.set(exported.name, { module, declaration });
  }

  return out;
}

/** The entries of the document: name to its declaration, Throws line and Scheme line. */
function parseEntries(text) {
  return text.split(/^### /m).slice(1).map((part) => ({
    name: /^`([^`]+)`\n/.exec(part)?.[1] ?? part.split('\n')[0],
    declaration: /```ts\n([\s\S]*?)\n```/.exec(part)?.[1],
    throws: /^- Throws: (.+)$/m.exec(part)?.[1],
    scheme: /^- Scheme: (.+)$/m.exec(part)?.[1],
  }));
}

export function checkApiDocs(text, exports) {
  const problems = [];
  const seen = new Set();
  const codes = new Set(exports.get('StealthErrorCode').declaration.match(/'[^']+'/g).map((code) => code.slice(1, -1)));

  for (const { name, declaration, throws, scheme } of parseEntries(text)) {
    const actual = exports.get(name);

    if (seen.has(name)) problems.push(`${name}: more than one entry`);
    seen.add(name);

    if (actual === undefined) {
      problems.push(`${name}: not an export of src/index.ts`);
      continue;
    }

    if (declaration !== actual.declaration) problems.push(`${name}: the declaration differs, src has\n${actual.declaration}`);
    if (throws === undefined) problems.push(`${name}: no "- Throws:" line`);
    if (!SCHEMES.has(scheme)) problems.push(`${name}: "- Scheme:" must be one of ${[...SCHEMES].join(', ')}`);

    // Error codes are written in code spans with a hyphen, and each must exist.
    for (const [, code] of (throws ?? '').matchAll(/`([a-z]+(?:-[a-z]+)+)`/g)) {
      if (!codes.has(code)) problems.push(`${name}: ${code} is not a StealthErrorCode`);
    }
  }

  for (const name of exports.keys()) {
    if (!seen.has(name)) problems.push(`${name}: exported but has no entry`);
  }

  return problems;
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const exports = exportedDeclarations();
  const problems = checkApiDocs(readFileSync(resolve(root, 'docs/API.md'), 'utf8'), exports);

  for (const problem of problems) console.error(problem);
  console.log(`docs/API.md: ${exports.size} exports, ${problems.length} problems`);
  process.exitCode = problems.length === 0 ? 0 : 1;
}
