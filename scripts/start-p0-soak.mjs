#!/usr/bin/env node
// Retired: the historical site-only command overwrote the global soak ledger.
// Never read credentials, contact a panel, or migrate its history implicitly.
const help = process.argv.length === 3 && process.argv[2] === "--help";
const message = "This site-only starter is retired. Use python3 scripts/start-p0-soak.py --help " +
  "for the installed-candidate website and two-MySQL workflow. Existing soak history was not changed.\n";
if (help) process.stdout.write(message);
else process.stderr.write(message);
process.exitCode = help ? 0 : 2;
