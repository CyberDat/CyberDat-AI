'use strict';
// No output of source text, sanitized copies, excerpts or model prompts.
const engine = require('./pid-engine.cjs');
const chunks = []; let bytes = 0;
process.stdin.on('data', chunk => {
  bytes += chunk.length;
  if (bytes > 256000) { process.exitCode = 1; process.stdin.destroy(); return; }
  chunks.push(chunk);
});
process.stdin.on('end', () => {
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
    const r = engine.analyze(text, engine.defaultOptions());
    process.stdout.write(JSON.stringify({ engine: r.engine, ruleset: r.ruleset,
      findings: r.counts.total, truncated: r.findingsTruncated }));
  } catch { process.exitCode = 1; }
});
