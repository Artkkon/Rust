// Two-process driver for the synthetic, signed DH QUIC read only.
// Share PAIR records over an independently authenticated management channel.
// Never log them or take a publisher key from the data connection.
'use strict'
const fs = require('node:fs')
const path = require('node:path')
const crypto = require('node:crypto')
const udp = require('node:dgram')
const dns = require('node:dns').promises
const { isIPv4 } = require('node:net')
const { createInterface } = require('node:readline')
const { spawn } = require('node:child_process')
const { setTimeout: delay } = require('node:timers/promises')

const args = process.argv.slice(2)
const replay = args.at(-1) === '--check-replay'
if (replay) args.pop()
const [exe, bind, mode, workload, role, client] = args
const publisher = role === 'publisher'
const isKey = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value) && !/^0+$/.test(value)
const isPeer = value => typeof value === 'string' && /^12D3KooW[1-9A-HJ-NP-Za-km-z]{44}$/.test(value)
const privateIP = ip => isIPv4(ip) && /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(ip)
if (!exe || !path.isAbsolute(exe) || !isKey(workload) ||
    !['lan', 'wan', 'loopback'].includes(mode) ||
    !(mode === 'loopback' ? bind === '127.0.0.1' : privateIP(bind)) ||
    !(publisher ? args.length === 6 && isPeer(client) : role === 'client' && args.length === 5)) {
  console.error('Usage: node demo_quic_pair.cjs <absolute-exe> <bind-ip> lan|wan|loopback <workload-hex> client|publisher [client-peer] [--check-replay]')
  process.exit(2)
}

function endpoint(ip, port) {
  if (!isIPv4(ip) || port < 1024 || port > 65535) throw Error('invalid UDP candidate')
  return '/ip4/' + ip + '/udp/' + port + '/quic-v1'
}

async function candidate(socket, local) {
  if (mode !== 'wan') return endpoint(bind, local)
  const { address } = await dns.lookup('stun.cloudflare.com', { family: 4 })
  const req = Buffer.concat([Buffer.from('000100002112a442', 'hex'), crypto.randomBytes(12)])
  return new Promise((resolve, reject) => {
    const fail = setTimeout(() => reject(Error('STUN timeout')), 9000)
    socket.on('message', (data, source) => {
      if (source.address !== address || source.port !== 3478 || data.length < 20 ||
          data.readUInt16BE() !== 257 || data.readUInt16BE(2) !== data.length - 20 ||
          !data.subarray(4, 20).equals(req.subarray(4))) return
      for (let i = 20; i + 4 <= data.length;) {
        const length = data.readUInt16BE(i + 2)
        if (i + 4 + length > data.length) return
        if (data.readUInt16BE(i) === 32 && length === 8 && data[i + 5] === 1) {
          const ip = Array.from(data.subarray(i + 8, i + 12), (b, j) => b ^ req[4 + j]).join('.')
          const port = data.readUInt16BE(i + 6) ^ 0x2112
          if (port < 1024) return
          clearTimeout(fail)
          resolve(endpoint(ip, port))
          return
        }
        i += 4 + Math.ceil(length / 4) * 4
      }
    })
    socket.send(req, 3478, address)
    // Keep this mapping while the independent coordinator starts the other peer.
    const tick = setInterval(() => socket.send(req, 3478, address), 4000)
    socket.once('close', () => clearInterval(tick))
  })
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
  const socket = udp.createSocket('udp4')
  let fixture, closed, root
  const input = createInterface({ input: process.stdin, crlfDelay: Infinity })
  const pair = input[Symbol.asyncIterator]()
  try {
    await new Promise((resolve, reject) => {
      socket.on('error', reject)
      socket.bind(0, bind, resolve)
    })
    const port = socket.address().port
    const address = await candidate(socket, port)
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
    const wait = setTimeout(() => input.close(), 75000)
    const line = await pair.next()
    clearTimeout(wait)
    if (line.done || line.value.length > 512) throw Error('missing peer approval')
    const other = JSON.parse(line.value)
    const addr = /^\/ip4\/([0-9.]+)\/udp\/([0-9]{1,5})\/quic-v1$/.exec(other.address)
    if (!addr || !isIPv4(addr[1]) || endpoint(addr[1], Number(addr[2])) !== other.address ||
        (mode === 'loopback' && addr[1] !== bind) || (mode === 'lan' && !privateIP(addr[1])) ||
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
    if (fs.existsSync(path.join(root, 'approved.pin'))) throw Error('unexpected manual pin')
    await new Promise(resolve => socket.close(resolve))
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
      const child = launch(command, { cwd: root, env, stdio: ['ignore', 'pipe', 'pipe'] })
      const result = finished(child)
      let out = '', err = ''
      child.stdout.on('data', data => { out += data })
      child.stderr.on('data', data => { err += data })
      await new Promise(resolve => child.once('close', resolve))
      const rc = await result
      if (fs.existsSync(path.join(root, 'approved.pin'))) throw Error('manual pin created')
      const events = out.split(/\r?\n/).filter(s => s.startsWith('[DEMO QUIC] '))
      for (const event of events) console.log(event)
      if (err.includes('without verified TEE')) console.log('TEE_UNVERIFIED')
      const authenticated = events.includes('[DEMO QUIC] DIRECT AUTHENTICATED')
      const verified = events.includes('[DEMO QUIC] SIGNED REFERENCE VERIFIED')
      const success = events.includes('[DEMO QUIC] ' + (publisher ?
        'DIRECT ACK RECEIVED' : 'DIRECT VERIFIED encrypted snapshot'))
      const used = err.includes('demo authorization already used or replay state unavailable')
      if (err.includes('invalid demo publisher signature or scope')) console.log('ISSUER_OR_SCOPE_REJECTED')
      return {rc, authenticated, verified, success, used}
    }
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
    try { socket.close() } catch {}
    if (fixture) {
      fixture.stdin.end()
      const code = await closed
      if (code !== 0 || !root || fs.existsSync(root)) throw Error('fixture cleanup failed')
      console.log('CLEAN')
    }
  }
}

main().then(code => process.exit(code)).catch(() => {
  console.error('Demo pairing failed')
  process.exit(1)
})
