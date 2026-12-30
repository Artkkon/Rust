// Only called by a manually requested CI run, after the native tests.
// Package the same fixture the test driver launched. Never walk target/
// or include a profile, pairing record, test log or Desktop executable.
'use strict'
const { createHash } = require('node:crypto')
const { execFileSync } = require('node:child_process')
const fs = require('node:fs')
const path = require('node:path')
const root = path.resolve(__dirname, '..')
const sha = process.env.FIELD_LAB_SHA
const git = args => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim()
if (!/^[0-9a-f]{40}$/.test(sha || '') || sha !== process.env.GITHUB_SHA ||
    sha !== git(['rev-parse', 'HEAD'])) throw Error('field lab source revision mismatch')
if (process.env.DH_TEST_BIN || process.env.CARGO_TARGET_DIR ||
    !path.isAbsolute(process.env.RUNNER_TEMP || '')) throw Error('unexpected field lab build layout')
const name = process.platform === 'win32' ? 'rust.exe' : 'rust'
const sources = ['target/debug/' + name, 'tools/demo_quic_pair.cjs', 'tools/demo_quic_pair.test.cjs']
if (git(['diff', '--name-only', 'HEAD', '--', 'Cargo.toml', 'Cargo.lock', 'src', ...sources.slice(1)])) {
  throw Error('modified field lab source')
}
const out = path.join(process.env.RUNNER_TEMP, 'dh-field-lab')
fs.mkdirSync(out)
const write = (file, data) => fs.writeFileSync(path.join(out, file), data, { flag: 'wx' })
const sums = []
for (const source of sources) {
  const file = path.join(root, source)
  if (!fs.lstatSync(file).isFile()) throw Error('expected regular field lab file')
  const data = fs.readFileSync(file)
  const base = path.basename(file)
  const digest = createHash('sha256').update(data).digest('hex')
  if (base === name) {
    if (!data.includes('--receipt-lab') || !data.includes('PAIR_AB_APPROVED')) throw Error('missing receipt fixture')
    write('BINARY_SHA256.txt', digest + '\n')
  }
  write(base, data)
  sums.push(digest + '  ' + base)
}
write('SOURCE_SHA.txt', sha + '\n')
write('SHA256SUMS', sums.join('\n') + '\n')
