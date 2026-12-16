/**
 * Writes the spec-trace vector files: `npm run spec-trace`. Output is deterministic; the test
 * suite rebuilds every file in memory and fails if it differs from the committed bytes.
 *
 * Fails loudly (exit 1, nothing written) if an expected scheme file or vector is missing or an
 * output is incomplete. See conformance/complete.ts.
 */
import { buildAll } from './build.ts';
import { checkSpecTraceComplete, runGenerator, writeAtomic } from '../complete.ts';

runGenerator(() => {
  const files = buildAll();
  checkSpecTraceComplete(files);
  for (const [name, text] of Object.entries(files)) {
    writeAtomic(new URL('./' + name, import.meta.url), text);
    console.log('wrote conformance/spec-trace/' + name + ' (' + text.length + ' bytes)');
  }
});
