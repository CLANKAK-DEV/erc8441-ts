/**
 * Writes the spec-trace vector files: `npm run spec-trace`. Output is deterministic; the test
 * suite rebuilds every file in memory and fails if it differs from the committed bytes.
 */
import { writeFileSync } from 'node:fs';

import { buildAll } from './build.ts';

for (const [name, text] of Object.entries(buildAll())) {
  writeFileSync(new URL('./' + name, import.meta.url), text);
  console.log('wrote conformance/spec-trace/' + name + ' (' + text.length + ' bytes)');
}
