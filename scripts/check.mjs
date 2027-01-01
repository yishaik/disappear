import { execFileSync } from 'node:child_process';
import { readdirSync } from 'node:fs';

for (const directory of ['backend', 'cli', 'evals', 'shared', 'scripts', 'site']) {
  for (const name of readdirSync(directory)) {
    if (/\.m?js$/.test(name)) execFileSync(process.execPath, ['--check', directory + '/' + name], { stdio: 'inherit' });
  }
}
if (process.platform !== 'win32') execFileSync('bash', ['-n', 'install.sh'], { stdio: 'inherit' });
