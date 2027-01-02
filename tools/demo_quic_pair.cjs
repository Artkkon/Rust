// Two-process driver for the synthetic, signed DH QUIC read only.
// Share PAIR records over an independently authenticated management channel.
// Never log them or take a publisher key from the data connection.
'use strict'
const fs = require('node:fs')
const path = require('node:path')
const udp = require('node:dgram')
const { isIPv4 } = require('node:net')
const { createInterface } = require('node:readline')
const { spawn } = require('node:child_process')
const { setTimeout: delay } = require('node:timers/promises')

const args = process.argv.slice(2)
const replay = args.at(-1) === '--check-replay'
const allowRelay = args.at(-1) === '--allow-relay'
if (replay || allowRelay) args.pop()
const [exe, requested, mode, workload, role, client] = args
let bind = requested
const publisher = role === 'publisher'
const isKey = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) && !/^0+$/.test(value)
const isPeer = value => typeof value === 'string' && /^12D3KooW[1-9A-HJ-NP-Za-km-z]{44}$/.test(value)
const privateIP = ip => isIPv4(ip) && /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(ip)
const sharedIP = ip => isIPv4(ip) && /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip)
function allowedBind(ip, scope) {
  if (scope === 'loopback') return ip === '127.0.0.1'
  return privateIP(ip) || (scope === 'wan' && sharedIP(ip))
}
function allowedPeer(ip, scope) {
  if (scope !== 'wan') return allowedBind(ip, scope)
  return isIPv4(ip) && !privateIP(ip) && !sharedIP(ip) &&
    !/^(0\.|127\.|169\.254\.)/.test(ip) && Number(ip.split('.')[0]) < 224
}

if (require.main === module && (!exe || !path.isAbsolute(exe) || !isKey(workload) ||
    !['lan', 'wan', 'loopback'].includes(mode) ||
    !(allowedBind(bind, mode) || (mode === 'wan' && bind === 'auto')) ||
    !(publisher ? args.length === 6 && isPeer(client) : role === 'client' && args.length === 5))) {
  console.error('Usage: node demo_quic_pair.cjs <absolute-exe> <bind-ip|auto-for-wan> lan|wan|loopback <workload-hex> client|publisher [client-peer] [--check-replay|--allow-relay]')
  process.exit(2)
}

function endpoint(ip, port) {
  if (!isIPv4(ip) || !Number.isInteger(port) || port < 1024 || port > 65535) throw Error('invalid UDP candidate')
  return '/ip4/' + ip + '/udp/' + port + '/quic-v1'
}

function finished(child) {
  return new Promise(resolve => {
    child.once('error', () => resolve(2))
    child.once('exit', code => resolve(code ?? 2))
  })
}

function launch(argv, options) {
  return spawn(exe, argv, { windowsHide: true, ...options })
}

async function main() {
  const timing = process.env.DH_QUIC_TIMING === '1'
  const start = process.hrtime.bigint()
  function mark(stage) {
    if (timing) console.log('DH_PAIR_TIME', stage, Date.now(), String((process.hrtime.bigint() - start) / 1000n))
  }
  let socket, reservation, released
  let fixture, closed, root
  const input = createInterface({ input: process.stdin, crlfDelay: Infinity })
  const pair = input[Symbol.asyncIterator]()
  try {
    let port, address
    if (mode === 'wan') {
      reservation = launch(['demo-quic-candidate', requested], { stdio: ['pipe', 'pipe', 'inherit'] })
      released = finished(reservation)
      reservation.stdin.on('error', () => {}) // check process exit before starting QUIC
      const stream = createInterface({ input: reservation.stdout })
      const line = await stream[Symbol.asyncIterator]().next()
      const fields = line.value?.split(' ')
      if (!fields || fields.length !== 5 || fields[0] !== 'CANDIDATE' ||
          !allowedBind(fields[1], mode) || !allowedPeer(fields[3], mode) ||
          (requested !== 'auto' && fields[1] !== requested)) {
        throw Error('no WAN candidate')
      }
      bind = fields[1]
      port = Number(fields[2])
      address = endpoint(fields[3], Number(fields[4]))
    } else {
      socket = udp.createSocket('udp4')
      await new Promise((resolve, reject) => {
        socket.on('error', reject)
        socket.bind(0, bind, resolve)
      })
      port = socket.address().port
      address = endpoint(bind, port)
    }
    const setup = ['demo-quic-fixture', role, String(port)]
    if (publisher) setup.push('--client', client, '--workload', workload)
    fixture = launch(setup, { stdio: ['pipe', 'pipe', 'inherit'] })
    closed = finished(fixture)
    const output = createInterface({ input: fixture.stdout })
    const lines = output[Symbol.asyncIterator]()
    // Identity initialization can also print local diagnostics. Keep them private.
    let issuer, match
    for (let i = 0; i < 8; i++) {
      const row = await lines.next()
      if (row.done) break
      if (row.value.startsWith('PUBLISHER ')) {
        if (!publisher || issuer) throw Error('unexpected publisher')
        issuer = row.value.match(/^PUBLISHER ([0-9a-f]{64})$/)?.[1]
        if (!isKey(issuer)) throw Error('publisher unavailable')
      }
      match = row.value.match(/^FIXTURE (\w+) (.+)$/)
      if (match) break
    }
    if (publisher && !issuer) throw Error('publisher unavailable')
    if (!match || !isPeer(match[1]) || !path.isAbsolute(match[2])) throw Error('fixture unavailable')
    const peer = match[1]
    root = match[2]
    console.log('PAIR', JSON.stringify({ role, address, peer, issuer }))
    mark('candidate')
    const wait = setTimeout(() => input.close(), 75000)
    const line = await pair.next()
    clearTimeout(wait)
    if (line.done || line.value.length > 512) throw Error('missing peer approval')
    const other = JSON.parse(line.value)
    const addr = /^\/ip4\/([0-9.]+)\/udp\/([0-9]{1,5})\/quic-v1$/.exec(other.address)
    if (!addr || !isIPv4(addr[1]) || endpoint(addr[1], Number(addr[2])) !== other.address ||
        !allowedPeer(addr[1], mode) ||
        !isPeer(other.peer) || other.peer === peer ||
        (publisher ? other.role !== 'client' || other.peer !== client :
                     other.role !== 'publisher' || !isKey(other.issuer))) throw Error('unexpected pairing')
    const env = { ...process.env }
    if (process.platform === 'win32') {
      for (const name of Object.keys(env)) if (name.toUpperCase() === 'LOCALAPPDATA') delete env[name]
      env.LOCALAPPDATA = root
    } else env.XDG_STATE_HOME = root
    const command = ['p2p', String(port), other.address + '/p2p/' + other.peer,
      publisher ? 'demo-quic-serve' : 'demo-quic-check', '--bind', bind,
      '--host', publisher ? peer : other.peer, '--client', publisher ? client : peer,
      '--workload', workload, '--issuer', publisher ? issuer : other.issuer]
    if (publisher) command.push('--grant', path.join(root, 'read.dhqr'))
    if (allowRelay) {
      // The relay pin must arrive through the same trusted coordinator.
      if (typeof other.relay !== 'string' || other.relay.length > 150 ||
          !/^\/ip4\/[0-9.]+\/udp\/[0-9]+\/quic-v1\/p2p\/[a-zA-Z0-9]+$/.test(other.relay)) {
        throw Error('missing relay pin')
      }
      command.push('--via', other.relay)
    } else if (other.relay !== undefined) throw Error('relay not requested')
    if (fs.existsSync(path.join(root, 'approved.pin'))) throw Error('unexpected manual pin')
    // Optional rendezvous time supplied by the trusted coordinator to both
    // endpoints. Keep the candidate alive until the simultaneous dial.
    mark('approval')
    if (other.startAtMs !== undefined) {
      const ms = other.startAtMs - Date.now()
      if (!Number.isSafeInteger(other.startAtMs) || ms < 0 || ms > 30000) {
        console.log('RENDEZVOUS_WINDOW_REJECTED')
        throw Error('invalid rendezvous window')
      }
      await delay(ms)
      if (Date.now() - other.startAtMs > 1500) {
        console.log('RENDEZVOUS_WINDOW_MISSED')
        throw Error('missed rendezvous')
      }
    }
    mark('release')
    if (reservation) {
      reservation.stdin.end('R')
      if (await released !== 0) throw Error('WAN mapping lost')
    } else await new Promise(resolve => socket.close(resolve))
    mark('released')
    const state = path.join(root, ...(process.platform === 'win32' ?
      ['DecentralHost', 'node-state'] : ['decentralhost', 'node']), 'node-' + port)
    function marker() {
      const files = fs.readdirSync(state).filter(name => /^[a-f0-9]{64}\.dhqr-used$/.test(name))
      if (files.length !== 1 || fs.readFileSync(path.join(state, files[0]), 'utf8') !== 'DHQR-used-v1') {
        throw Error('expected exactly one claim')
      }
      return files[0]
    }
    const run = async () => {
      mark('launch')
      const child = launch(command, { cwd: root, env, stdio: ['ignore', 'pipe', 'pipe'] })
      const result = finished(child)
      const events = []
      let err = ''
      // Forward complete milestones while this session is still alive. A
      // coordinator may use READY to release the other approved candidate.
      // Other stdout can contain private local diagnostics.
      const output = createInterface({ input: child.stdout, crlfDelay: Infinity })
      output.on('line', line => {
        if (line.startsWith('[DEMO QUIC] ')) {
          events.push(line)
          console.log(line)
        } else if (timing && /^DH_QUIC_TIME (bound|ready|dial|punch|timeout|authenticated) [123] [0-9]{1,16} [0-9]{1,12}$/.test(line)) {
          console.log(line)
        }
      })
      child.stderr.on('data', data => { err += data })
      await new Promise(resolve => child.once('close', resolve))
      const rc = await result
      mark('end')
      if (fs.existsSync(path.join(root, 'approved.pin'))) throw Error('manual pin created')
      const direct = events.includes('[DEMO QUIC] DIRECT AUTHENTICATED')
      const relayed = events.includes('[DEMO QUIC] RELAY AUTHENTICATED')
      if (relayed && (!allowRelay || direct || !events.includes('[DEMO QUIC] DIRECT TIMEOUT') ||
          !events.includes('[DEMO QUIC] RELAY LINK VERIFIED') ||
          (publisher && !events.includes('[DEMO QUIC] RELAY RESERVED')))) throw Error('invalid circuit')
      const authenticated = direct || relayed
      if (rc !== 0 && !authenticated) console.log(allowRelay ? 'ROUTE_UNCONFIRMED' : 'DIRECT_UNCONFIRMED')
      if (err.includes('without verified TEE')) console.log('TEE_UNVERIFIED')
      const verified = events.includes('[DEMO QUIC] SIGNED REFERENCE VERIFIED')
      const route = relayed ? 'RELAY' : 'DIRECT'
      const success = events.includes('[DEMO QUIC] ' + route + (publisher ?
        ' ACK RECEIVED' : ' VERIFIED encrypted snapshot'))
      const used = err.includes('demo authorization already used or replay state unavailable')
      if (err.includes('invalid demo publisher signature or scope')) console.log('ISSUER_OR_SCOPE_REJECTED')
      return {rc, authenticated, verified, success, used}
    }
    console.log('PAIR_APPROVED')
    const first = await run()
    console.log('DH_EXIT', first.rc)
    if (first.rc !== 0 || !first.authenticated || !first.success || (!publisher && !first.verified)) return 1
    const usedMarker = marker()
    if (replay) {
      await delay(1800)
      const second = await run()
      console.log('REPLAY_EXIT', second.rc)
      if (second.rc !== 1 || !second.authenticated || second.success || second.verified ||
          (!publisher && !second.used) || marker() !== usedMarker) throw Error('inconclusive replay check')
      if (!publisher) console.log('REPLAY_REJECTED_WITH_MARKER')
    }
    return 0
  } finally {
    input.close()
    process.stdin.pause()
    if (reservation) {
      if (!reservation.stdin.writableEnded) reservation.stdin.end()
      await released
    }
    try { socket?.close() } catch {}
    if (fixture) {
      fixture.stdin.end()
      const code = await closed
      if (code !== 0 || !root || fs.existsSync(root)) throw Error('fixture cleanup failed')
      console.log('CLEAN')
    }
  }
}

if (require.main === module) {
  main().then(code => process.exit(code)).catch(() => {
    console.error('Demo pairing failed')
    process.exit(1)
  })
} else {
  module.exports = { allowedBind, allowedPeer }
}
