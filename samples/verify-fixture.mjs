import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

const args = process.argv.slice(2);
const flag = (name) => {
  const idx = args.indexOf(name);
  return idx === -1 ? '' : (args[idx + 1] ?? '');
};

const outPath = flag('--out') || '.plate-verify/results.sarif';
const summaryOut = flag('--summary-out');
const suites = flag('--suite') || 'editor';
const seed = flag('--seed') || '1337';

const sarif = {
  $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
  runs: [
    {
      results: [],
      tool: {
        driver: {
          informationUri: 'https://platejs.org/pricing',
          name: 'plate-verify',
          rules: [],
          version: '1.0.0-sample',
        },
      },
    },
  ],
  version: '2.1.0',
};

mkdirSync(dirname(outPath), { recursive: true });
writeFileSync(outPath, JSON.stringify(sarif, null, 2) + '\n');

if (summaryOut) {
  mkdirSync(dirname(summaryOut), { recursive: true });
  writeFileSync(
    summaryOut,
    [
      '<!-- plate-verify-summary -->',
      '### Plate Verify CI (sample fixture)',
      '',
      `- Suites: \`${suites}\``,
      `- Seed: \`${seed}\``,
      '- Findings: **0**',
      '',
    ].join('\n')
  );
}

console.log(`plate-verify sample passed (suites=${suites}, seed=${seed})`);
