// Starts the API and the web app together. Ctrl+C stops both.
import { spawn } from 'node:child_process';

const children = ['server', 'web'].map((name) =>
  spawn('npm', ['run', 'dev', '-w', `@ciphershare/${name}`], { stdio: 'inherit', shell: true }),
);
for (const child of children) {
  // One without the other is not useful.
  child.on('exit', (code) => {
    for (const other of children) other.kill();
    process.exitCode = code ?? 1;
  });
}
