// Run after building the demo-quic-fixture binary. No external traffic.
'use strict'
const { test } = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const fs = require('node:fs')
const os = require('node:os')
const { spawn, spawnSync } = require('node:child_process')
const { createInterface } = require('node:readline')
const { randomBytes } = require('node:crypto')
const { setTimeout: delay } = require('node:timers/promises')
const { allowedBind, allowedPeer } = require('./demo_quic_pair.cjs')
const exe = path.resolve(process.env.DH_TEST_BIN || path.join(__dirname, '..', 'target',
  'debug', process.platform === 'win32' ? 'rust.exe' : 'rust'))

test('STUN rebind check rejects other routes or extra arguments without echoing input', () => {
  for (const args of [[], ['loopback'], ['auto', '--server', 'example.invalid'], ['auto', '12345']]) {
    const run = spawnSync(exe, ['wan-rebind-check', ...args], { timeout: 3000, windowsHide: true })
    assert.equal(run.status, 1)
    assert.equal(run.stdout.length, 0)
    assert.equal(run.stderr.toString().trim(), 'Error: "wan-rebind-check auto"')
  }
})

test('shared IPv4 is only a local WAN binding', () => {
  for (const n of [63, 64, 69, 70, 99, 100, 119, 120, 127, 128]) {
    const ip = '100.' + n + '.255.255'
    const shared = n >= 64 && n < 128
    assert.equal(allowedBind(ip, 'wan'), shared)
    assert.equal(allowedPeer(ip, 'wan'), !shared)
    assert.equal(allowedBind(ip, 'lan'), false)
    assert.equal(allowedPeer(ip, 'lan'), false)
  }
  for (const ip of ['0.0.0.0', '127.0.0.1', '169.254.1.1', '224.1.2.3', '100.064.1.2']) {
    assert.equal(allowedBind(ip, 'wan'), false)
    assert.equal(allowedPeer(ip, 'wan'), false)
  }
  assert.equal(allowedBind('172.31.0.1', 'wan'), true)
  assert.equal(allowedBind('172.32.0.1', 'wan'), false)
  assert.equal(allowedPeer('10.0.0.1', 'wan'), false)
  assert.equal(allowedPeer('10.0.0.1', 'lan'), true)
})

async function pair({ invalidTime = false, circuit = false, wrongIssuer = false, directFirst = false,
  native = false, unsolicited = false, early, silent = false, immediate = false } = {}) {
  let relay, relayResult, sink
  const sources = new Set()

  const workload = randomBytes(32).toString('hex')
  const children = []
  async function endpoint(role, ...args) {
    const argv = native
      ? ['demo-quic-session', 'loopback', workload, role, ...args]
      : [path.join(__dirname, 'demo_quic_pair.cjs'), exe, '127.0.0.1', 'loopback', workload, role, ...args]
    if (circuit || directFirst) argv.push('--allow-relay')
    else if (!native) argv.push('--check-replay')
    const child = spawn(native ? exe : process.execPath, argv, {
      windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'],
      env: { ...process.env, DH_QUIC_TIMING: silent || immediate ? '1' : '0' }
    })
    children.push(child)
    const result = new Promise((resolve, reject) => {
      child.once('error', reject)
      child.once('close', resolve)
    })
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]()
    // The local Linux identity backend can print a diagnostic before PAIR.
    let first = await lines.next()
    while (!first.done && !first.value.startsWith('PAIR ')) first = await lines.next()
    assert.ok(first.value?.startsWith('PAIR '), 'missing fixture, check DH_TEST_BIN')
    const record = JSON.parse(first.value.slice(5))
    assert.ok(record.role === role && record.address.startsWith('/ip4/127.0.0.1/udp/'))
    return { child, lines, result, record }
  }
  try {
    const client = await endpoint('client')
    const host = await endpoint('publisher', client.record.peer)
    let via
    if (directFirst || unsolicited) {
      // A valid but unreachable relay pin must not be used on a healthy direct path.
      sink = require('node:dgram').createSocket('udp4')
      await new Promise(resolve => sink.bind(0, '127.0.0.1', resolve))
      sink.once('message', () => assert.fail('relay contacted on healthy direct path'))
      // Reuse a third real libp2p identity, with no synthetic PeerId encodings.
      const third = await endpoint('client')
      via = '/ip4/127.0.0.1/udp/' + sink.address().port + '/quic-v1/p2p/' + third.record.peer
      third.child.stdin.end()
      await third.result
    }
    if (circuit || silent) {
      // Blackhole only the direct path. Keep the two original source ports
      // observable without assuming a specific QUIC retransmission cadence.
      sink = require('node:dgram').createSocket('udp4')
      sink.on('message', (_, src) => sources.add(src.port))
      await new Promise(resolve => sink.bind(0, '127.0.0.1', resolve))
    }
    if (circuit) {
      const pin = ({ record }) => record.address + '/p2p/' + record.peer
      relay = spawn(exe, ['demo-quic-relay', 'loopback', pin(host), pin(client)],
        { windowsHide: true, stdio: ['ignore', 'pipe', 'inherit'] })
      relayResult = new Promise(resolve => relay.once('close', resolve))
      const lines = createInterface({ input: relay.stdout })[Symbol.asyncIterator]()
      const first = await lines.next()
      assert.ok(first.value?.startsWith('RELAY /ip4/127.0.0.1/udp/'))
      via = first.value.slice(6)
      relay.events = (async () => {
        const events = []
        for await (const line of lines) events.push(line)
        return events
      })()
    }
    // Leave headroom for scheduling the two children on busy CI hosts.
    const startAtMs = early || immediate || silent ? undefined : Date.now() + (invalidTime ? -100 : 1000)
    // Keep the late peer's candidate reserved. Start the delay at actual
    // listener readiness, independently of wall clocks and process startup.
    const leader = early === 'client' ? client : early === 'publisher' ? host : undefined
    const beforeApproval = []
    if (leader) {
      const late = leader === client ? host : client
      leader.child.stdin.end(JSON.stringify(late.record) + '\n')
      let row
      do {
        row = await leader.lines.next()
        assert.ok(!row.done, 'early peer never became ready')
        beforeApproval.push(row.value)
      } while (row.value !== '[DEMO QUIC] READY')
      // The driver must forward READY while the exchange is still live.
      // Only native tests intentionally miss the first handshake window.
      if (native) await delay(5500)
    }
    await Promise.all([[client, host], [host, client]].map(async ([local, other]) => {
      const approved = { ...other.record, startAtMs }
      if (wrongIssuer && local === client) {
        const { publicKey } = require('node:crypto').generateKeyPairSync('ed25519')
        approved.issuer = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('hex')
      }
      if (directFirst || unsolicited) approved.relay = via
      if (circuit || silent) {
        if (circuit) approved.relay = via
        approved.address = '/ip4/127.0.0.1/udp/' + sink.address().port + '/quic-v1'
      }
      if (local !== leader) local.child.stdin.end(JSON.stringify(approved) + '\n')
      const events = local === leader ? beforeApproval : []
      for await (const line of local.lines) events.push(line)
      assert.equal(await local.result, invalidTime || wrongIssuer || unsolicited || silent ? 1 : 0, events.join(' / '))
      assert.ok(events.includes('CLEAN'))
      const retries = events.filter(line => line === '[DEMO QUIC] DIRECT RETRY').length
      if ((!leader || !native) && !silent) assert.equal(retries, 0)
      if (silent || immediate) {
        const pairs = events.filter(s => s.startsWith('DH_PAIR_TIME '))
        const links = events.filter(s => s.startsWith('DH_QUIC_TIME '))
        assert.ok(pairs.every(s => /^DH_PAIR_TIME [a-z]+ \d+ \d+$/.test(s)))
        assert.ok(links.every(s => /^DH_QUIC_TIME [a-z]+ [123] \d+ \d+$/.test(s)))
        const phases = ['candidate', 'approval', 'release', 'released', 'launch', 'end']
        const dial = local === client ? 'dial' : 'punch'
        const attempt = ['bound 1', 'ready 1', dial + ' 1']
        assert.deepEqual(pairs.map(s => s.split(' ')[1]), silent ? phases : [...phases, 'launch', 'end'])
        assert.deepEqual(links.map(s => s.split(' ').slice(1, 3).join(' ')), silent
          ? [...attempt, 'timeout 1', dial + ' 2', 'timeout 2', dial + ' 3', 'timeout 3']
          : [...attempt, 'authenticated 1', ...attempt, 'authenticated 1'])
      } else assert.ok(!events.some(line => line.startsWith('DH_QUIC_TIME ') || line.startsWith('DH_PAIR_TIME ')))
      if (silent) {
        assert.equal(retries, 2)
        assert.equal(events.filter(line => line === '[DEMO QUIC] DIRECT TIMEOUT').length, 1)
        assert.ok(events.includes('DH_EXIT 1') && events.includes('DIRECT_UNCONFIRMED'))
        // TEE_UNVERIFIED is a fixture warning, independent of QUIC success.
        assert.deepEqual(events.filter(line => line.startsWith('[DEMO QUIC] ')), [
          '[DEMO QUIC] READY', '[DEMO QUIC] DIRECT RETRY', '[DEMO QUIC] DIRECT RETRY',
          '[DEMO QUIC] DIRECT TIMEOUT'
        ])
        assert.ok(!events.some(line => line.startsWith('REPLAY_EXIT ')))
      } else if (invalidTime || unsolicited) {
        if (invalidTime) assert.ok(events.includes('RENDEZVOUS_WINDOW_REJECTED'))
        assert.ok(!events.some(line => line.includes('READY') || line.startsWith('DH_EXIT')))
      } else if (wrongIssuer) {
        // A setup failure is never proof of issuer rejection. Report only
        // fixed milestones, even if a subprocess prints private pairing data.
        const passed = ['READY', 'DIRECT TIMEOUT', 'RELAY LINK VERIFIED',
          'RELAY RESERVED', 'RELAY AUTHENTICATED'].filter(stage =>
          events.includes('[DEMO QUIC] ' + stage))
        const stages = ['RENDEZVOUS_WINDOW_REJECTED', 'RENDEZVOUS_WINDOW_MISSED',
          'PAIR_APPROVED'].filter(name => events.includes(name))
        const trace = [local === client ? 'client' : 'publisher', ...stages, ...passed,
          events.includes('DH_EXIT 1') ? 'DH failed' : 'driver ended'].join(' / ')
        assert.ok(events.includes('[DEMO QUIC] RELAY AUTHENTICATED'), trace)
        if (local === client) assert.ok(events.includes('ISSUER_OR_SCOPE_REJECTED'), trace)
        assert.ok(!events.some(line => /ACK RECEIVED|VERIFIED encrypted snapshot|SIGNED REFERENCE VERIFIED/.test(line)))
      } else if (directFirst) {
        assert.ok(events.includes('DH_EXIT 0') && events.includes('[DEMO QUIC] DIRECT AUTHENTICATED'))
        assert.ok(!events.some(line => line.includes('RELAY')))
      } else if (circuit) {
        if (!native) assert.ok(events.includes('DH_EXIT 0'))
        if (local === client) assert.ok(events.includes('[DEMO QUIC] SIGNED REFERENCE VERIFIED'))
        assert.ok(events.includes('[DEMO QUIC] DIRECT TIMEOUT'))
        assert.ok(events.includes('[DEMO QUIC] RELAY AUTHENTICATED'))
        assert.ok(events.includes(local === host
          ? '[DEMO QUIC] RELAY ACK RECEIVED' : '[DEMO QUIC] RELAY VERIFIED encrypted snapshot'))
      } else if (native) {
        assert.ok(events.includes('[DEMO QUIC] DIRECT AUTHENTICATED'))
        assert.ok(events.includes(local === host
          ? '[DEMO QUIC] DIRECT ACK RECEIVED' : '[DEMO QUIC] DIRECT VERIFIED encrypted snapshot'))
        if (leader) {
          assert.equal(retries, local === leader ? 1 : 0)
          assert.equal(events.filter(line => line === '[DEMO QUIC] DIRECT AUTHENTICATED').length, 1)
          assert.equal(events.filter(line => line === '[DEMO QUIC] SIGNED REFERENCE VERIFIED').length, local === client ? 1 : 0)
          assert.equal(events.filter(line => /ACK RECEIVED|VERIFIED encrypted snapshot/.test(line)).length, 1)
          assert.ok(!events.some(line => /RELAY|DIRECT TIMEOUT/.test(line)))
        }
      } else {
        assert.ok(events.includes('DH_EXIT 0') && events.includes('REPLAY_EXIT 1'))
        assert.equal(events.filter(line => line === '[DEMO QUIC] READY').length, 2)
        assert.ok(events.includes(local === host
          ? '[DEMO QUIC] DIRECT ACK RECEIVED' : 'REPLAY_REJECTED_WITH_MARKER'))
      }
    }))
    if (silent) {
      assert.deepEqual(sources, new Set([client, host].map(({ record }) => Number(record.address.split('/')[4]))))
    }
    if (circuit) {
      assert.equal(await relayResult, 0)
      const events = await relay.events
      assert.equal(events.filter(x => x === 'RELAY LINK AUTHENTICATED').length, 2)
      assert.ok(events.includes('RELAY HOST RESERVED'))
      assert.ok(events.includes('RELAY CIRCUIT ACCEPTED'))
    }
  } finally {
    sink?.close()
    if (relay && relay.exitCode === null) relay.kill()
    for (const child of children) child.stdin.end()
  }
}

test('simultaneous signed UDP read, ACK and replay rejection', () => pair())
test('unscheduled signed read and replay have separate timing records', () => pair({ immediate: true }))
test('silent direct path retries twice on the original ports and fails closed', () => pair({ silent: true }))
test('elapsed rendezvous window stops both sides before dialing', () => pair({ invalidTime: true }))

test('direct timeout falls back to one approved signed circuit', () => pair({ circuit: true }))
test('a configured relay stays unused on direct success', () => pair({ directFirst: true }))
test('relay cannot authorize a different publisher', () => pair({ circuit: true, wrongIssuer: true }))
test('native direct exchange', () => pair({ native: true }))
for (const early of ['client', 'publisher']) {
  test('live READY from the ' + early + ' releases the second driver without a timestamp',
    () => pair({ early }))
  test('skewed direct exchange with early ' + early + ' and no shared clock',
    () => pair({ native: true, early }))
}
test('native endpoints fall back through a pinned relay', () => pair({ native: true, circuit: true }))
test('native rejects unsolicited relay before dialing', () => pair({ native: true, unsolicited: true }))

test('receipt exercise refuses WAN mode and external addresses', async () => {
  for (const args of [['auto'], ['loopback', 'extra']]) {
    const child = spawn(exe, ['demo-quic-ack-check', ...args], { windowsHide: true, stdio: 'ignore' })
    assert.equal(await new Promise((resolve, reject) => {
      child.once('error', reject)
      child.once('close', resolve)
    }), 1)
  }
})

test('after relay A loses the ACK relay B confirms only the original receipt', async () => {
  const child = spawn(exe, ['demo-quic-ack-check', 'loopback'],
    { windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'], timeout: 75000 })
  const code = new Promise((resolve, reject) => {
    child.once('error', reject)
    child.once('close', resolve)
  })
  // Never include ephemeral pins, raw node output or paths in an assertion.
  const allowed = new Set([
    'RELAY HOST RESERVED', 'RELAY CIRCUIT ACCEPTED',
    '[DEMO QUIC] SIGNED REFERENCE VERIFIED', '[DEMO QUIC] RELAY ACK RECEIVED',
    'RELAY_A COMMITTED_ACK_WITHHELD', 'RELAY_A STOPPED_UNCONFIRMED',
    'RELAY_B RECEIPT_CONFIRMED sent=1 processed=1 duplicates=0', 'CLEAN'
  ])
  const steps = []
  for await (const line of createInterface({ input: child.stdout })) {
    if (allowed.has(line)) steps.push(line)
  }
  assert.equal(await code, 0, steps.join(' / '))
  assert.deepEqual(steps, [
    'RELAY HOST RESERVED', 'RELAY CIRCUIT ACCEPTED',
    '[DEMO QUIC] SIGNED REFERENCE VERIFIED',
    'RELAY_A COMMITTED_ACK_WITHHELD', 'RELAY_A STOPPED_UNCONFIRMED',
    'RELAY HOST RESERVED', 'RELAY CIRCUIT ACCEPTED',
    'RELAY_B RECEIPT_CONFIRMED sent=1 processed=1 duplicates=0', 'CLEAN'
  ])
})

// Keep native processes independent and never print pairing records on error.
function fixtureGroup() {
  const live = []
  async function start(args, prefix, extra, onLine) {
    const child = spawn(exe, args, { windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'], timeout: 70000 })
    const code = new Promise((resolve, reject) => {
      child.once('error', reject)
      child.once('close', resolve)
    })
    live.push({ child, code })
    const it = createInterface({ input: child.stdout })[Symbol.asyncIterator]()
    // A fresh Linux profile prints a local creation diagnostic before PAIR_AB.
    // Never log the private path or discard network events to find a later pin.
    let first = (await it.next()).value
    if (first?.startsWith('Создан ключ идентичности узла в ')) {
      first = (await it.next()).value
    }
    assert.ok(first?.startsWith(prefix), 'missing fixture participant')
    let next
    if (extra) {
      const line = (await it.next()).value
      assert.ok(line?.startsWith(extra), 'missing second contact')
      next = line.slice(extra.length)
    }
    const events = []
    const done = (async () => {
      for await (const line of it) {
        events.push(line)
        onLine?.(line, child)
      }
      return code
    })()
    return { child, record: first.slice(prefix.length), next, events, done }
  }
  async function close() {
    for (const { child } of live) if (child.exitCode === null && child.signalCode === null) child.kill()
    await Promise.allSettled(live.map(p => p.code))
  }
  return { start, live, close }
}

async function receiptPair(fault = '') {
  const workload = randomBytes(32).toString('hex')
  const { start, live, close } = fixtureGroup()
  async function endpoint(role, ...args) {
    const p = await start(['demo-quic-session', 'loopback', workload, role, ...args, '--receipt-lab'], 'PAIR_AB ')
    p.record = JSON.parse(p.record)
    assert.equal(p.record.role, role)
    assert.ok(p.record.address !== p.record.receiptAddress)
    return p
  }
  function count(p, event) {
    return p.events.filter(line => line === event).length
  }
  try {
    const client = await endpoint('client')
    const host = await endpoint('publisher', client.record.peer)
    const hub = field => start(['demo-quic-relay', 'loopback',
      ...[host, client].map(p => p.record[field] + '/p2p/' + p.record.peer)], 'RELAY ')
    const a = await hub('address')
    const b = await hub('receiptAddress')
    assert.equal(new Set(live.map(p => p.child.pid)).size, 4)
    const unavailable = fault === 'no A' ? a : fault === 'no B' ? b : null
    if (unavailable) {
      unavailable.child.kill()
      await unavailable.done
    }
    for (const [self, other] of [[host, client], [client, host]]) {
      const pair = { ...other.record, relay: a.record, receiptRelay: b.record }
      if (fault === 'same key') pair.receiptRelay = b.record.split('/p2p/')[0] + '/p2p/' + a.record.split('/p2p/')[1]
      if (fault === 'same address') pair.receiptRelay = a.record.split('/p2p/')[0] + '/p2p/' + b.record.split('/p2p/')[1]
      if (fault === 'endpoint key') pair.receiptRelay = b.record.split('/p2p/')[0] + '/p2p/' + client.record.peer
      if (fault === 'unknown') pair.force = true
      if (fault === 'missing') delete pair.receiptRelay
      self.child.stdin.end(JSON.stringify(pair) + '\n')
    }
    const outcomes = await Promise.all([host.done, client.done])
    assert.deepEqual(outcomes, fault ? [1, 1] : [0, 0])
    for (const endpoint of [host, client]) {
      assert.equal(count(endpoint, 'CLEAN'), 1)
      assert.ok(!endpoint.events.some(line => /DIRECT|RELAY ACK RECEIVED/.test(line)))
      if (fault) assert.ok(!endpoint.events.some(line => line.startsWith('RELAY_B RECEIPT_CONFIRMED')))
    }
    if (unavailable) {
      for (const endpoint of [host, client]) {
        assert.equal(count(endpoint, 'PAIR_AB_APPROVED'), 1)
        const stages = endpoint.events.filter(line => line.startsWith('PREFLIGHT '))
        assert.deepEqual(stages, unavailable === b
          ? ['PREFLIGHT B START']
          : ['PREFLIGHT B START', 'PREFLIGHT B AUTHENTICATED', 'PREFLIGHT A START'])
        assert.ok(!endpoint.events.some(line => /SIGNED REFERENCE|RELAY_[AB] |SHA256/.test(line)))
      }
      if (unavailable === b) {
        assert.equal(a.events.length, 0, 'A contacted before B was ready')
      } else {
        assert.equal(await b.done, 0)
        assert.equal(count(b, 'RELAY CIRCUIT ACCEPTED'), 1)
      }
      return
    }
    if (fault) {
      for (const endpoint of [host, client]) {
        assert.equal(count(endpoint, 'PAIR_AB_APPROVED'), 0)
        assert.ok(!endpoint.events.some(line => line.includes('RELAY')))
      }
      return
    }
    assert.equal(count(client, '[DEMO QUIC] SIGNED REFERENCE VERIFIED'), 1)
    for (const relay of [a, b]) {
      assert.equal(await relay.done, 0)
      assert.equal(count(relay, 'RELAY LINK AUTHENTICATED'), 2)
      for (const step of ['RELAY HOST RESERVED', 'RELAY CIRCUIT ACCEPTED', 'RELAY SESSION ENDED']) {
        assert.equal(count(relay, step), 1)
      }
    }
    const digests = []
    for (const endpoint of [host, client]) {
      const publishing = endpoint === host
      assert.deepEqual(endpoint.events.filter(line => line.startsWith('PREFLIGHT ')), [
        'PREFLIGHT B START', 'PREFLIGHT B AUTHENTICATED',
        'PREFLIGHT A START', 'PREFLIGHT A AUTHENTICATED'
      ])
      const verified = publishing ? '[DEMO QUIC] RELAY AUTHENTICATED' : '[DEMO QUIC] SIGNED REFERENCE VERIFIED'
      assert.ok(endpoint.events.indexOf('PREFLIGHT A AUTHENTICATED') < endpoint.events.indexOf(verified))
      const first = publishing ? 'STOPPED_UNCONFIRMED' : 'COMMITTED_ACK_WITHHELD'
      const counts = publishing ? 'sent=1 processed=0' : 'sent=0 processed=1'
      const records = endpoint.events.filter(line => /^RELAY_[AB] /.test(line))
      const expected = ['RELAY_A ' + first, 'RELAY_B RECEIPT_CONFIRMED ' + counts + ' duplicates=0']
      assert.equal(records.length, expected.length)
      for (const [i, line] of records.entries()) {
        const [stage, digest] = line.split(' SHA256 ')
        assert.equal(stage, expected[i])
        assert.ok(/^[0-9a-f]{64}$/.test(digest))
        digests.push(digest)
      }
    }
    assert.equal(digests.length, 4)
    assert.equal(new Set(digests).size, 1)
  } finally {
    await close()
  }
}

test('four-process receipt uses both approved circuits for one digest', () => receiptPair())
test('four-process receipt fails before release on invalid dual approvals', async () => {
  for (const fault of ['same key', 'same address', 'endpoint key', 'missing', 'unknown']) await receiptPair(fault)
})
test('four-process receipt never starts A if B is unavailable', () => receiptPair('no B'))
test('four-process receipt without A cannot confirm on an authenticated B', () => receiptPair('no A'))

async function preparedPair(meeting) {
  const { start, close } = fixtureGroup()
  try {
    const link = (role, mover) => start(
      ['wan-link-check', 'loopback', (meeting ? '--meet-' : '--') + role,
        ...(mover || !meeting ? ['--prepared'] : [])],
      'DH_WAN_CONTACT:', mover ? 'DH_WAN_NEXT_CONTACT:' : undefined
    )
    const a = await link('move', true)
    const b = await link('follow', false)
    assert.ok(a.record !== a.next && a.record.split('/p2p/')[1] === a.next.split('/p2p/')[1])
    const helper = meeting && await start(['wan-meet', 'loopback', a.record, b.record, '45',
      '--next', a.next], 'MEET ')
    a.child.stdin.end(b.record + (meeting ? ' ' + helper.record : '') + '\n')
    b.child.stdin.end(a.record + ' ' + (meeting ? helper.record : a.next) + '\n')
    for (const p of [a, b]) {
      assert.equal(await p.done, 0)
      const once = event => assert.equal(p.events.filter(x => x === '[WAN] ' + event).length, 1, event)
      if (meeting) {
        once('MEET RETRY AGREED')
        once('DIRECT CONFIRMED AFTER MEETING')
      } else {
        once('PREPARED INITIAL VERIFIED')
        once(p === a ? 'LOCAL MAPPING CHANGED' : 'PEER ADDRESS VERIFIED')
        once('RECONNECTED')
      }
    }
    if (helper) {
      assert.equal(await helper.done, 0)
      assert.deepEqual(helper.events.filter(x => /PROOFS|PREPARED/.test(x)), [
        'MEET PAIR PROOFS VERIFIED', 'MEET PREPARED CONTACT ATTEMPT', 'MEET PREPARED PAIR VERIFIED'
      ])
    }
  } finally {
    await close()
  }
}

test('prepared port reconnects both existing processes with one approval', () => preparedPair(false))
test('prepared port re-registers once and both peers verify the new direct route', () => preparedPair(true))

async function livePair(revoke, watched = false) {
  const { start, close } = fixtureGroup()
  const dir = watched && fs.mkdtempSync(path.join(os.tmpdir(), 'dh-live-'))
  const file = role => path.join(dir, role.slice(2))
  try {
    const link = role => start(['wan-link-check', 'loopback', role, '--live',
      ...(watched ? ['--watch-contact', file(role)] : [])],
      'DH_WAN_CONTACT:', undefined, (line, child) => {
        if (revoke === role && line === '[WAN] LIVE PORT AGREED') {
          if (watched && role === '--move') fs.unlinkSync(file(role))
          else if (watched) fs.renameSync(file(role) + '.next', file(role))
          else if (role === '--move') child.stdin.end()
          else child.stdin.write('revoke\n')
        }
      })
    const a = await link('--move')
    const b = await link('--follow')
    if (watched) {
      fs.writeFileSync(file('--move'), b.record + '\r\n', { flag: 'wx' })
      fs.writeFileSync(file('--follow'), a.record + '\n', { flag: 'wx' })
      if (revoke === '--follow') fs.copyFileSync(file(revoke), file(revoke) + '.next')
    }
    // Exactly one initial address goes to each process. Keep both pipes open.
    a.child.stdin.write(b.record + '\n')
    b.child.stdin.write(a.record + '\n')
    for (const p of [a, b]) {
      const code = await p.done
      const states = p.events.filter(line => /^\[WAN\] [A-Z ]+$/.test(line))
      assert.ok(!p.events.some(line => line.includes('DH_WAN_NEXT_CONTACT:')))
      if (watched) {
        assert.ok(!p.events.some(line => line.includes(dir)))
        assert.equal(states.shift(), '[WAN] LIVE CONTACT WATCHED')
      }
      assert.equal(code, revoke ? 1 : 0, states.join(', '))
      // These records describe local progress only. Loopback never queries
      // STUN, and a revoked pair must not enter the replacement handshake.
      const progress = p.events.filter(line => line.startsWith('DH_WAN_PORT:'))
      const expected = p === a
        ? ['socket_bound', 'listener_ready', 'dial_queued', 'handshake_matched']
        : ['offer_checked', 'punch_queued', 'handshake_matched']
      if (revoke) {
        // A remote withdrawal can race with the local bind. The mover
        // still needs a fresh Open reply before submitting the dial.
        const remoteCancel = p === a && revoke === '--follow'
        assert.ok(progress.length <= (remoteCancel ? 2 : 1))
        if (p === a || revoke === '--follow') assert.ok(progress.length >= 1)
        expected.length = progress.length
      }
      assert.deepEqual(progress, expected.map(name => 'DH_WAN_PORT:' + name))
      if (revoke) {
        if (p === (revoke === '--move' ? a : b)) {
          assert.ok(states.includes('[WAN] LIVE PORT AGREED'))
          assert.ok(states.includes('[WAN] LIVE REVOKED'))
        }
        assert.ok(!states.some(line => /ATTEMPT|BOTH PATHS|LAST REPLY|SWITCH|MAPPING CHANGED|ADDRESS VERIFIED|ORIGINAL VERIFIED/.test(line)))
      } else {
        assert.deepEqual(states, [
          '[WAN] LIVE INITIAL VERIFIED', '[WAN] LIVE PORT AGREED', '[WAN] LIVE PORT ATTEMPT',
          '[WAN] LIVE BOTH PATHS VERIFIED', '[WAN] LIVE LAST REPLY CONFIRMED',
          p === a ? '[WAN] LOCAL MAPPING CHANGED' : '[WAN] PEER ADDRESS VERIFIED',
          '[WAN] LIVE SWITCH VERIFIED'
        ])
      }
    }
  } finally {
    await close()
    if (watched) fs.rmSync(dir, { recursive: true, force: true })
  }
}

test('live port switch proves overlapping paths and retires only the old link', () => livePair())
test('live port offer expires on mover EOF before the new dial', () => livePair('--move'))
test('live port offer can be revoked by the follower before the new dial', () => livePair('--follow'))
test('live port switch with matching contact files keeps both original pins', () => livePair(undefined, true))
test('live port removal on mover revokes the offer before the new dial', () => livePair('--move', true))
test('live port replacement with identical bytes on follower revokes the offer', () => livePair('--follow', true))

test('live port rejects missing, mismatched and multi-line contact files before dialing', async () => {
  const { start, close } = fixtureGroup()
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dh-approval-'))
  const file = path.join(dir, 'contact')
  try {
    const b = await start(['wan-link-check', 'loopback', '--follow', '--live'], 'DH_WAN_CONTACT:')
    for (const bad of ['absent', 'wrong port', 'extra pin']) {
      const a = await start(['wan-link-check', 'loopback', '--move', '--live', '--watch-contact', file],
        'DH_WAN_CONTACT:')
      if (bad === 'wrong port') {
        const other = b.record.replace(/\/udp\/(\d+)\//, (_, port) => '/udp/' + (port === '4200' ? 4201 : 4200) + '/')
        assert.ok(other !== b.record)
        fs.writeFileSync(file, other)
      } else if (bad === 'extra pin') {
        fs.writeFileSync(file, b.record + '\n' + a.record)
      }
      a.child.stdin.write(b.record + '\n')
      assert.equal(await a.done, 1)
      assert.deepEqual(a.events.filter(line => line.startsWith('[WAN]')), ['[WAN] LIVE REVOKED'])
    }
  } finally {
    await close()
    fs.rmSync(dir, { recursive: true, force: true })
  }
})

test('live port watch requires an absolute path and an explicit live role', () => {
  for (const args of [
    ['--move', '--live', '--watch-contact', 'relative'],
    ['--follow', '--watch-contact', os.tmpdir()],
    ['--meet-move', '--live', '--watch-contact', os.tmpdir()],
    ['--move', '--prepared', '--watch-contact', os.tmpdir()],
    ['--follow', '--live', '--watch-contact']
  ]) {
    const run = spawnSync(exe, ['wan-link-check', 'loopback', ...args], { timeout: 3000, windowsHide: true })
    assert.equal(run.status, 1)
    assert.ok(!run.stdout.includes('DH_WAN_CONTACT:'))
  }
})
