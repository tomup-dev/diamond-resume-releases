#!/usr/bin/env node
// Sets the shared password of the download page: asks for it twice (the typing is not shown),
// derives a salted PBKDF2 hash and writes only the salt and the hash into index.html.
// The password itself is never stored. Run it again to change the password, then commit index.html.
//
//   node set-password.mjs
//   DOWNLOAD_PAGE_PASSWORD=... node set-password.mjs      (no prompt, for a script)
import { readFileSync, writeFileSync } from 'node:fs';
import { pbkdf2Sync, randomBytes } from 'node:crypto';

const ITERATIONS = 210000;
const MIN_LENGTH = 10;
const file = new URL('./index.html', import.meta.url);

function ask(label) {
  return new Promise(resolve => {
    const { stdin, stdout } = process;
    stdout.write(label);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    let text = '';
    const onData = chunk => {
      for (const char of chunk) {
        if (char === '\r' || char === '\n' || char === '\u0004') {
          stdin.setRawMode(false); stdin.pause(); stdin.off('data', onData); stdout.write('\n');
          return resolve(text);
        }
        if (char === '\u0003') { stdout.write('\n'); process.exit(130); }
        if (char === '\u007f' || char === '\b') text = text.slice(0, -1); else text += char;
      }
    };
    stdin.on('data', onData);
  });
}

let password = process.env.DOWNLOAD_PAGE_PASSWORD;
if (!password) {
  if (!process.stdin.isTTY) { console.error('Run this in a terminal, or set DOWNLOAD_PAGE_PASSWORD.'); process.exit(1); }
  password = await ask('New password: ');
  if (password !== await ask('Again: ')) { console.error('The two do not match.'); process.exit(1); }
}
if (password.length < MIN_LENGTH) { console.error(`Use at least ${MIN_LENGTH} characters.`); process.exit(1); }

const salt = randomBytes(16);
const hash = pbkdf2Sync(password, salt, ITERATIONS, 32, 'sha256');
const block = `/* AUTH:BEGIN */\nconst AUTH = { iterations: ${ITERATIONS}, salt: '${salt.toString('base64')}', hash: '${hash.toString('base64')}' };\n/* AUTH:END */`;
const html = readFileSync(file, 'utf8');
if (!/\/\* AUTH:BEGIN \*\/[\s\S]*?\/\* AUTH:END \*\//.test(html)) { console.error('index.html has no AUTH block.'); process.exit(1); }
writeFileSync(file, html.replace(/\/\* AUTH:BEGIN \*\/[\s\S]*?\/\* AUTH:END \*\//, block));
console.log('Done. Commit and push index.html; the new password is live in a minute or so.');
