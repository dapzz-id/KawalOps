import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';

const root = fileURLToPath(new URL('.', import.meta.url));
const destination = join(root, 'public', 'browser-ssh');
mkdirSync(destination, { recursive: true });
const source = join(root, 'browser-ssh');
const goRoot = execFileSync('go', ['env', 'GOROOT'], { encoding: 'utf8' }).trim();
execFileSync('go', ['build', '-trimpath', '-ldflags=-s -w', '-o', join(destination, 'client.wasm'), '.'], {
  cwd: source,
  env: { ...process.env, GOOS: 'js', GOARCH: 'wasm', CGO_ENABLED: '0' },
  stdio: 'inherit',
});
function copyArtifact(from, name) {
  const target = join(destination, name);
  if (existsSync(target)) chmodSync(target, 0o644);
  writeFileSync(target, readFileSync(from));
}

copyArtifact(join(goRoot, 'lib', 'wasm', 'wasm_exec.js'), 'wasm_exec.js');
copyArtifact(join(goRoot, 'LICENSE'), 'go-runtime.LICENSE');
const crypto = execFileSync('go', ['list', '-m', '-f', '{{.Dir}}', 'golang.org/x/crypto'], {
  cwd: source, encoding: 'utf8',
}).trim();
copyArtifact(join(crypto, 'LICENSE'), 'go-x-crypto.LICENSE');
