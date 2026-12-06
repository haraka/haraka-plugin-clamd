import assert from 'node:assert/strict'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { afterEach, beforeEach, describe, it } from 'node:test'

import { makePlugin, makeConnection } from '@haraka/test-fixtures'

const t = {}

const _set_up = () => {
  t.plugin = makePlugin('clamd')
  t.connection = makeConnection({ withTxn: true })
}

const runHook = (call) => new Promise((resolve) => call((...a) => resolve(a)))
const results = () => t.connection.transaction.results.get('clamd')
const skipLen = () => results().skip.length

describe('plugins/clamd', () => {
  describe('load_clamd_ini', () => {
    beforeEach(_set_up)

    it('none', () => {
      assert.deepEqual(t.plugin.skip_list, [])
    })

    it('defaults', () => {
      const cfg = t.plugin.cfg.main
      assert.equal(cfg.clamd_socket, 'localhost:3310')
      assert.equal(cfg.timeout, 30)
      assert.equal(cfg.connect_timeout, 10)
      assert.equal(cfg.max_size, 26214400)
      assert.equal(cfg.only_with_attachments, false)
      assert.equal(cfg.randomize_host_order, false)
    })

    it('reject opts', () => {
      const yes = [
        'Encrypted.',
        'Heuristics.Structured.',
        'Heuristics.Structured.CreditCardNumber',
        'Broken.Executable.',
        'PUA.',
        'Heuristics.OLE2.ContainsMacros',
        'Heuristics.Safebrowsing.',
        'Heuristics.Safebrowsing.Suspected-phishing_safebrowsing.clamav.net',
        'Sanesecurity.Junk.50402.UNOFFICIAL',
      ]
      const no = [
        'Sanesecurity.UNOFFICIAL.oops',
        'Phishing',
        'Heuristics.Phishing.Email.SpoofedDomain',
        'Suspect.Executable',
        'MattWuzHere',
      ]
      for (const v of yes) assert.ok(t.plugin.rejectRE.test(v), v)
      for (const v of no) assert.ok(!t.plugin.rejectRE.test(v), v)
    })
  })

  describe('load_clamd_ini alias', () => {
    beforeEach(_set_up)

    it('maps only_with_attachment -> only_with_attachments', () => {
      const orig = t.plugin.config.get.bind(t.plugin.config)
      t.plugin.config.get = (name, ...rest) => {
        const cfg = orig(name, ...rest)
        if (name === 'clamd.ini') cfg.main.only_with_attachment = 'true'
        return cfg
      }
      t.plugin.load_clamd_ini()
      assert.equal(t.plugin.cfg.main.only_with_attachments, true)
    })
  })

  describe('clamd_data', () => {
    beforeEach(_set_up)

    const runData = () =>
      runHook((next) => t.plugin.clamd_data(next, t.connection))

    it('attachment hook flags clamd_found_attachment', async () => {
      t.plugin.cfg.main.only_with_attachments = true
      t.connection.transaction.attachment_hooks = (cb) =>
        cb('application/pdf', 'evil.pdf', {})
      await runData()
      assert.equal(t.connection.transaction.notes.clamd_found_attachment, true)
    })

    it('only_with_attachments, false', async () => {
      assert.equal(t.plugin.cfg.main.only_with_attachments, false)
      await runData()
      assert.equal(t.connection.transaction.parse_body, false)
    })

    it('only_with_attachments, true', async () => {
      t.plugin.cfg.main.only_with_attachments = true
      t.connection.transaction.attachment_hooks = () => {}
      await runData()
      assert.equal(t.plugin.cfg.main.only_with_attachments, true)
      assert.equal(t.connection.transaction.parse_body, true)
    })
  })

  describe('clamd_data_post', () => {
    beforeEach(_set_up)

    const runPost = () =>
      runHook((next) => t.plugin.clamd_data_post(next, t.connection))

    it('skip attachment', async () => {
      t.connection.transaction.notes = { clamd_found_attachment: false }
      t.plugin.cfg.main.only_with_attachments = true
      await runPost()
      assert.ok(skipLen() > 0)
    })

    it('skip authenticated', async () => {
      t.connection.notes.auth_user = 'user'
      t.plugin.cfg.check.authenticated = false
      await runPost()
      assert.ok(skipLen() > 0)
    })

    it('checks local IP', async () => {
      t.connection.remote.is_local = true
      t.plugin.cfg.check.local_ip = true
      await runPost()
      assert.equal(skipLen(), 0)
    })

    it('skips local IP', async () => {
      t.connection.remote.is_local = true
      t.plugin.cfg.check.local_ip = false
      await runPost()
      assert.ok(skipLen() > 0)
    })

    it('checks private IP', async () => {
      t.connection.remote.is_private = true
      t.plugin.cfg.check.private_ip = true
      await runPost()
      assert.equal(skipLen(), 0)
    })

    it('skips private IP', async () => {
      t.connection.remote.is_private = true
      t.plugin.cfg.check.private_ip = false
      await runPost()
      assert.ok(skipLen() > 0)
    })

    it('checks public ip', async () => {
      await runPost()
      assert.equal(skipLen(), 0)
    })

    it('skip localhost if check.local_ip = false and check.private_ip = true', async () => {
      t.connection.remote.is_local = true
      t.connection.remote.is_private = true
      t.plugin.cfg.check.local_ip = false
      t.plugin.cfg.check.private_ip = true
      await runPost()
      assert.ok(skipLen() > 0)
    })

    it('checks localhost if check.local_ip = true and check.private_ip = false', async () => {
      t.connection.remote.is_local = true
      t.connection.remote.is_private = true
      t.plugin.cfg.check.local_ip = true
      t.plugin.cfg.check.private_ip = false
      await runPost()
      assert.equal(skipLen(), 0)
    })

    it('message too big', async () => {
      t.connection.transaction.data_bytes = 513
      t.plugin.cfg.main.max_size = 512
      await runPost()
      assert.ok(skipLen() > 0)
    })
  })

  describe('send_clamd_predata', () => {
    beforeEach(_set_up)

    it('writes the proper commands to clamd socket', async () => {
      const received = []
      const server = net.createServer((socket) => {
        socket.on('data', (data) => received.push(data))
      })
      await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
      const ended = new Promise((resolve) =>
        server.on('connection', (s) => s.on('end', resolve)),
      )
      const client = net.connect(server.address().port, '127.0.0.1')
      await new Promise((resolve) => client.on('connect', resolve))
      await t.plugin.send_clamd_predata(client)
      client.end()
      await ended
      server.close()

      const header = 'Received: from Haraka clamd plugin\r\n'
      const len = Buffer.alloc(4)
      len.writeUInt32BE(header.length)
      assert.deepEqual(
        Buffer.concat(received),
        Buffer.concat([Buffer.from('zINSTREAM\0'), len, Buffer.from(header)]),
      )
    })

    it('rejects when the socket is gone', async () => {
      const client = new net.Socket()
      client.destroy()
      await assert.rejects(t.plugin.send_clamd_predata(client))
    })
  })

  describe('load_excludes', () => {
    beforeEach(_set_up)

    it('parses wildcard/regex skips and excludes', () => {
      t.plugin.config.get = () => [
        'Eicar-Test-*', // wildcard skip
        '/^Foo\\.Bar/', // regex skip
        '!Sanesecurity-*', // wildcard exclude
        '!/^PUA\\./', // regex exclude
        '!/([/', // invalid regex exclude -> logged & skipped
      ]
      t.plugin.load_excludes()
      assert.equal(t.plugin.skip_list.length, 2)
      assert.equal(t.plugin.skip_list_exclude.length, 2)
      assert.ok(t.plugin.skip_list[0].test('Eicar-Test-Signature'))
      assert.ok(t.plugin.skip_list[1].test('Foo.Bar.Thing'))
      assert.ok(t.plugin.skip_list_exclude[0].test('Sanesecurity-Foo'))
      assert.ok(t.plugin.skip_list_exclude[1].test('PUA.Win.Foo'))
      assert.ok(!t.plugin.skip_list_exclude[1].test('NotPUA.Win.Foo'))
    })

    it('logs and skips an invalid regex entry', () => {
      t.plugin.config.get = () => ['/([/']
      assert.doesNotThrow(() => t.plugin.load_excludes())
      assert.equal(t.plugin.skip_list.length, 0)
    })
  })

  describe('clamd_data_post (full clamd exchange)', () => {
    let server

    const primeTxn = () =>
      new Promise((done) => {
        _set_up()
        const txn = t.connection.transaction
        txn.message_stream.add_line('Subject: hi\r\n')
        txn.message_stream.add_line('\r\n')
        txn.message_stream.add_line('body\r\n')
        txn.message_stream.add_line_end(done)
      })

    const startClamd = (reply, host = '127.0.0.1') =>
      new Promise((resolve) => {
        server = net.createServer((s) => {
          s.on('data', () => {})
          s.on('end', () => s.end(reply))
        })
        if (host.startsWith('/')) {
          server.listen(host, () => resolve(host))
        } else {
          server.listen(0, host, () => {
            const { port } = server.address()
            const fmt = host.includes(':')
              ? `[${host}]:${port}`
              : `${host}:${port}`
            resolve(fmt)
          })
        }
      })

    const run = async ({ reply, host, tweak } = {}) => {
      await primeTxn()
      if (reply !== undefined) {
        t.plugin.cfg.main.clamd_socket = await startClamd(reply, host)
      }
      tweak?.(t.plugin, t.connection)
      return runHook((next) => t.plugin.clamd_data_post(next, t.connection))
    }

    afterEach((t, done) => {
      const s = server
      server = null
      if (s && s.listening) return s.close(done)
      done()
    })

    it('passes a clean message', async () => {
      const args = await run({ reply: 'stream: OK\n' })
      assert.deepEqual(args, [])
      assert.ok(results().pass.includes('clean'))
    })

    it('DENYs an infected message', async () => {
      const [code, msg] = await run({
        reply: 'stream: Eicar-Test-Signature FOUND\n',
      })
      assert.equal(code, DENY)
      assert.match(msg, /infected with Eicar-Test-Signature/)
    })

    it('accepts a virus when reject.virus is false', async () => {
      const args = await run({
        reply: 'stream: Eicar-Test FOUND\n',
        tweak: (p) => {
          p.cfg.reject.virus = false
        },
      })
      assert.deepEqual(args, [])
      assert.ok(results().fail.includes('Eicar-Test'))
    })

    it('continues past a clamd size-limit error', async () => {
      const args = await run({ reply: 'INSTREAM size limit exceeded\n' })
      assert.deepEqual(args, [])
      assert.ok(
        results()
          .err.join()
          .match(/size limit/),
      )
    })

    it('virus with reject-option disabled -> header + accept', async () => {
      // Phishing is disabled by default: matches allRE but not rejectRE
      const args = await run({
        reply: 'stream: Heuristics.Phishing.Email FOUND\n',
      })
      assert.deepEqual(args, [])
      assert.match(
        t.connection.transaction.header.get('X-Haraka-Virus'),
        /Heuristics\.Phishing\.Email/,
      )
    })

    it('every category reject off -> header + accept', async () => {
      const args = await run({
        reply: 'stream: PUA.Win.Packer FOUND\0',
        tweak: (plugin) => {
          for (const k of Object.keys(plugin.cfg.reject)) {
            if (k !== 'virus' && k !== 'error') plugin.cfg.reject[k] = false
          }
          const get = plugin.config.get.bind(plugin.config)
          plugin.config.get = (f, ...rest) =>
            f === 'clamd.ini' ? plugin.cfg : get(f, ...rest)
          plugin.load_clamd_ini()
        },
      })
      assert.deepEqual(args, [])
      assert.equal(
        t.connection.transaction.header.get('X-Haraka-Virus'),
        'PUA.Win.Packer',
      )
    })

    it('DENYSOFTs when the message stream is already piping', async () => {
      const [code] = await run({
        reply: 'stream: OK\0',
        tweak: (plugin, connection) => {
          connection.transaction.message_stream.pipe = () => {
            throw new Error('Cannot pipe while currently piping')
          }
        },
      })
      assert.equal(code, DENYSOFT)
      assert.match(results().err.join(), /currently piping/)
    })

    it('connects over a unix domain socket', async () => {
      const sock = path.join(os.tmpdir(), `clamd-test-${process.pid}.sock`)
      const args = await run({ reply: 'stream: OK\n', host: sock })
      assert.deepEqual(args, [])
    })

    it('skip_list_exclude match -> DENY', async () => {
      const [code] = await run({
        reply: 'stream: Eicar-Test FOUND\n',
        tweak: (p) => {
          p.skip_list_exclude = [/Eicar/]
        },
      })
      assert.equal(code, DENY)
    })

    it('skip_list match -> header + accept', async () => {
      const args = await run({
        reply: 'stream: Eicar-Test FOUND\n',
        tweak: (p) => {
          p.skip_list = [/Eicar/]
        },
      })
      assert.deepEqual(args, [])
      assert.match(
        t.connection.transaction.header.get('X-Haraka-Virus'),
        /Eicar-Test/,
      )
    })

    it('unknown clamd result -> DENYSOFT', async () => {
      const [code] = await run({
        reply: 'mystery response\n',
        tweak: (p) => {
          p.cfg.reject.error = true
        },
      })
      assert.equal(code, DENYSOFT)
    })

    it('honors randomize_host_order across a host list', async () => {
      const args = await run({
        reply: 'stream: OK\n',
        tweak: (p) => {
          p.cfg.main.clamd_socket = `${p.cfg.main.clamd_socket} ${p.cfg.main.clamd_socket}`
          p.cfg.main.randomize_host_order = true
        },
      })
      assert.deepEqual(args, [])
    })

    it('skips relaying senders when check.relay=false', async () => {
      const args = await run({
        tweak: (p, c) => {
          c.relaying = true
          p.cfg.check.relay = false
        },
      })
      assert.deepEqual(args, [])
      assert.ok(results().skip.includes('relay'))
    })

    it('connects to an IPv6 literal host', async () => {
      const args = await run({ reply: 'stream: OK\n', host: '::1' })
      assert.deepEqual(args, [])
    })

    it('DENYSOFTs when no clamd host is reachable', async () => {
      const args = await run({
        tweak: (p) => {
          p.cfg.main.clamd_socket = '127.0.0.1:1'
          p.cfg.reject.error = true
        },
      })
      assert.equal(args[0], DENYSOFT)
    })

    it('DENYSOFTs (not hangs) when a host entry is unparseable', async () => {
      // net_utils.endpoint rejects a malformed host; the throw must be caught
      // so the hook still calls next() rather than hanging the data_post hook.
      const args = await run({
        tweak: (p) => {
          p.cfg.main.clamd_socket = '@@@'
          p.cfg.reject.error = true
        },
      })
      assert.equal(args[0], DENYSOFT)
    })

    it('DENYSOFTs when clamd connects but never replies (scan timeout)', async () => {
      await primeTxn()
      // Server that accepts the connection and drains data but never sends a response,
      // simulating a clamd that stalls mid-scan (e.g. during a database reload).
      let serverConn = null
      server = net.createServer({ allowHalfOpen: true }, (s) => {
        serverConn = s
        s.on('data', () => {})
      })
      const addr = await new Promise((resolve) => {
        server.listen(0, '127.0.0.1', () => {
          const { port } = server.address()
          resolve(`127.0.0.1:${port}`)
        })
      })
      t.plugin.cfg.main.clamd_socket = addr
      t.plugin.cfg.main.timeout = 0.05 // 50 ms so the test runs fast
      t.plugin.cfg.reject.error = true
      const [code] = await runHook((next) =>
        t.plugin.clamd_data_post(next, t.connection),
      )
      // Destroy the server-side socket so afterEach's server.close() can complete;
      // with allowHalfOpen:true the server never auto-closes after receiving client FIN.
      serverConn?.destroy()
      assert.equal(code, DENYSOFT)
      const r = t.connection.transaction.results.get('clamd')
      assert.ok(r.err.join().includes('timed out'))
    })
  })

  describe('register', () => {
    beforeEach(_set_up)

    it('registers explicit data + data_post hooks', () => {
      assert.ok(t.plugin.hooks.data.includes('clamd_data'))
      assert.ok(t.plugin.hooks.data_post.includes('clamd_data_post'))
    })
  })

  describe('handle_clamd', () => {
    beforeEach(_set_up)

    it('clean line -> pass, CONT', () => {
      const args = t.plugin.handle_clamd(t.connection, 'stream: OK')
      assert.deepEqual(args, [])
      assert.ok(results().pass.includes('clean'))
    })

    it('virus line -> fail + DENY', () => {
      const [code, msg] = t.plugin.handle_clamd(
        t.connection,
        'stream: Eicar-Test-Signature FOUND',
      )
      assert.equal(code, DENY)
      assert.match(msg, /infected with Eicar-Test-Signature/)
      assert.ok(results().fail.includes('Eicar-Test-Signature'))
    })

    it('virus accepted when reject.virus is false', () => {
      t.plugin.cfg.reject.virus = false
      const args = t.plugin.handle_clamd(
        t.connection,
        'stream: Eicar-Test FOUND',
      )
      assert.deepEqual(args, [])
      assert.ok(results().fail.includes('Eicar-Test'))
    })

    it('size-limit line -> err, CONT', () => {
      const args = t.plugin.handle_clamd(
        t.connection,
        'INSTREAM size limit exceeded',
      )
      assert.deepEqual(args, [])
      assert.match(results().err.join(), /size limit/)
    })

    it('unknown line -> err; DENYSOFT when reject.error', () => {
      t.plugin.cfg.reject.error = true
      const [code] = t.plugin.handle_clamd(t.connection, 'wat')
      assert.equal(code, DENYSOFT)
      assert.match(results().err.join(), /unknown result/)
    })
  })
})
