// Run after building the demo-quic-fixture binary. No external traffic.
'use strict'
const { test } = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const { spawn } = require('node:child_process')
const { createInterface } = require('node:readline')
const { randomBytes } = require('node:crypto')
const exe = path.resolve(process.env.DH_TEST_BIN || path.join(__dirname, '..', 'target',
  'debug', process.platform === 'win32' ? 'rust.exe' : 'rust'))

async function pair(invalidTime) {
  const workload = randomBytes(32).toString('hex')
  const children = []
  async function endpoint(role, ...args) {
    const child = spawn(process.execPath, [path.join(__dirname, 'demo_quic_pair.cjs'),
      exe, '127.0.0.1', 'loopback', workload, role, ...args, '--check-replay'],
      { windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'] })
    children.push(child)
    const result = new Promise((resolve, reject) => {
      child.once('error', reject)
      child.once('close', resolve)
    })
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]()
    const first = await lines.next()
    assert.ok(first.value?.startsWith('PAIR '), 'missing fixture, check DH_TEST_BIN')
    const record = JSON.parse(first.value.slice(5))
    assert.ok(record.role === role && record.address.startsWith('/ip4/127.0.0.1/udp/'))
    return { child, lines, result, record }
  }
  try {
    const client = await endpoint('client')
    const host = await endpoint('publisher', client.record.peer)
    const startAtMs = Date.now() + (invalidTime ? -100 : 400)
    await Promise.all([[client, host], [host, client]].map(async ([local, other]) => {
      local.child.stdin.end(JSON.stringify({ ...other.record, startAtMs }) + '\n')
      const events = []
      for await (const line of local.lines) events.push(line)
      assert.equal(await local.result, invalidTime ? 1 : 0)
      assert.ok(events.includes('CLEAN'))
      if (invalidTime) {
        assert.ok(!events.some(line => line.includes('READY') || line.startsWith('DH_EXIT')))
      } else {
        assert.ok(events.includes('DH_EXIT 0') && events.includes('REPLAY_EXIT 1'))
        assert.ok(events.includes(local === host
          ? '[DEMO QUIC] DIRECT ACK RECEIVED' : 'REPLAY_REJECTED_WITH_MARKER'))
      }
    }))
  } finally {
    for (const child of children) child.stdin.end()
  }
}

test('simultaneous signed UDP read, ACK and replay rejection', () => pair(false))
test('elapsed rendezvous window stops both sides before dialing', () => pair(true))
