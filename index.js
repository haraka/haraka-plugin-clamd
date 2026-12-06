import net from 'node:net'

import * as net_utils from '@haraka/net-utils'
import * as utils from '@haraka/utils'

export function load_excludes() {
  this.loginfo('Loading excludes file')
  const list = this.config.get('clamd.excludes', 'list', () => {
    this.load_excludes()
  })

  const exclude = []
  const skip = []
  for (const element of list) {
    try {
      const { negated, re } = parse_exclude(element)
      ;(negated ? exclude : skip).push(re)
    } catch (e) {
      this.logerror(`${e.message} (entry: ${element})`)
    }
  }

  this.skip_list_exclude = exclude
  this.skip_list = skip
}

function parse_exclude(element) {
  const negated = element[0] === '!'
  const body = negated ? element.slice(1) : element
  const re =
    body[0] === '/'
      ? new RegExp(body.slice(1, -1), 'i')
      : new RegExp(utils.wildcard_to_regexp(body), 'i')
  return { negated, re }
}

export function load_clamd_ini() {
  this.cfg = this.config.get(
    'clamd.ini',
    {
      booleans: [
        '-main.randomize_host_order',
        '-main.only_with_attachments',
        '+reject.virus',
        '+reject.error',

        '+reject.Broken.Executable',
        '+reject.Structured', // DLP options
        '+reject.Encrypted',
        '+reject.PUA',
        '+reject.OLE2',
        '+reject.Safebrowsing',
        '+reject.UNOFFICIAL',

        // prone to false positives.
        '-reject.Phishing',

        '+check.authenticated',
        '+check.relay',
        '+check.private_ip',
        '+check.local_ip',
      ],
    },
    () => {
      this.load_clamd_ini()
    },
  )

  const defaults = {
    clamd_socket: 'localhost:3310',
    timeout: 30,
    connect_timeout: 10,
    max_size: 26214400,
  }

  for (const key of Object.keys(defaults)) {
    if (this.cfg.main[key] === undefined) {
      this.cfg.main[key] = defaults[key]
    }
  }

  const rejectPatterns = {
    'Broken.Executable': '^Broken\\.Executable\\.?',
    Encrypted: '^Encrypted\\.',
    PUA: '^PUA\\.',
    Structured: '^Heuristics\\.Structured\\.',
    OLE2: '^Heuristics\\.OLE2\\.ContainsMacros',
    Safebrowsing: '^Heuristics\\.Safebrowsing\\.',
    Phishing: '^Heuristics\\.Phishing\\.',
    UNOFFICIAL: '\\.UNOFFICIAL$',
  }

  const enabled = Object.keys(rejectPatterns).filter((o) => this.cfg.reject[o])
  this.allRE = new RegExp(Object.values(rejectPatterns).join('|'))
  // with every category off, nothing matches and those viruses are tagged
  this.rejectRE = enabled.length
    ? new RegExp(enabled.map((o) => rejectPatterns[o]).join('|'))
    : /(?!)/

  // resolve mismatch between docs (...attachment) and code (...attachments)
  if (this.cfg.main.only_with_attachment !== undefined) {
    this.cfg.main.only_with_attachments = !!this.cfg.main.only_with_attachment
  }
}

export function register() {
  this.load_excludes()
  this.load_clamd_ini()
  // explicit hooks (not magic hook_*) so the plugin can be inherited; don't
  // rename. guarded so inheritors don't re-register. haraka/Haraka#3604
  if (this.name === 'clamd') {
    this.register_hook('data', 'clamd_data')
    this.register_hook('data_post', 'clamd_data_post')
  }
}

export function clamd_data(next, connection) {
  if (!this.cfg.main.only_with_attachments) return next()

  if (!this.should_check(connection)) return next()

  const txn = connection.transaction
  txn.parse_body = true
  txn.attachment_hooks((ctype, filename) => {
    connection.logdebug(this, `found ctype=${ctype}, filename=${filename}`)
    txn.notes.clamd_found_attachment = true
  })

  next()
}

export async function clamd_data_post(next, connection) {
  if (!this.should_check(connection)) return next()

  const txn = connection.transaction
  const { cfg } = this

  if (cfg.main.only_with_attachments && !txn.notes.clamd_found_attachment) {
    connection.logdebug(this, 'skipping: no attachments found')
    txn.results.add(this, { skip: 'no attachments' })
    return next()
  }

  if (txn.data_bytes > cfg.main.max_size) {
    txn.results.add(this, { skip: 'exceeds max size', emit: true })
    return next()
  }

  const hosts = cfg.main.clamd_socket.split(/[,; ]+/).filter(Boolean)
  if (cfg.main.randomize_host_order) utils.shuffle(hosts)

  for (let i = 0; i < hosts.length; i++) {
    const host = hosts[i]
    connection.logdebug(this, `trying host: ${host}`)

    const outcome = await scan_against(this, connection, txn, host)
    const decision = classify_outcome(
      this,
      connection,
      host,
      i === hosts.length - 1,
      outcome,
    )
    if (decision.retry) continue
    return next(...decision.next)
  }

  txn.results.add(this, { err: 'connecting' })
  return next(...defer_on_error(cfg, 'Error connecting to virus scanner').next)
}

const RETRY = { retry: true }
const ACCEPT = { next: [] }

function defer_on_error(cfg, msg) {
  return { next: cfg.reject.error ? [DENYSOFT, msg] : [] }
}

// Map a single host's scan outcome to either a retry (try the next host) or
// the final next() arguments. The transient kinds (connect_failed, and a
// post_connect_error or unknown result that isn't from the last host) retry;
// everything else is terminal.
function classify_outcome(plugin, connection, host, isLast, outcome) {
  const { cfg } = plugin
  const txn = connection.transaction

  if (!txn) return ACCEPT // client disconnected while clamd was scanning

  if (outcome.kind === 'connect_failed') {
    connection.logerror(
      plugin,
      `Connection to ${host} failed: ${outcome.reason}`,
    )
    return RETRY
  }

  if (outcome.kind === 'post_connect_error') {
    if (!isLast) {
      connection.logwarn(plugin, `error on host ${host}: ${outcome.reason}`)
      return RETRY
    }
    txn.results.add(plugin, { err: `error on host ${host}: ${outcome.reason}` })
    return defer_on_error(cfg, 'Virus scanner error')
  }

  if (outcome.kind === 'scan_timeout') {
    txn.results.add(plugin, { err: 'clamd timed out' })
    return defer_on_error(cfg, 'Virus scanner timed out')
  }

  const parsed = parse_clamd_result(outcome.line)

  if (parsed.kind === 'clean') {
    txn.results.add(plugin, { pass: 'clean', emit: true })
    return ACCEPT
  }

  if (parsed.kind === 'size_limit') {
    txn.results.add(plugin, {
      err: 'INSTREAM size limit exceeded. Check StreamMaxLength in clamd.conf',
    })
    return ACCEPT
  }

  if (parsed.kind === 'virus') {
    return classify_virus(plugin, connection, parsed.virus)
  }

  if (!isLast) {
    connection.logwarn(
      plugin,
      `unknown result: '${outcome.line}' from host ${host}`,
    )
    return RETRY
  }
  txn.results.add(plugin, {
    err: `unknown result: '${outcome.line}' from host ${host}`,
  })
  return defer_on_error(cfg, 'Error running virus scanner')
}

function classify_virus(plugin, connection, virus) {
  const txn = connection.transaction
  if (!txn) return ACCEPT // client disconnected while clamd was scanning
  txn.results.add(plugin, { fail: virus || 'virus', emit: true })
  const decision = decide_virus_action(plugin, virus)
  if (decision.matched_exclusion) {
    connection.logwarn(plugin, `${virus} matches exclusion`)
  }
  if (decision.action === 'pass') {
    if (decision.tag) txn.add_header('X-Haraka-Virus', virus)
    return ACCEPT
  }
  return { next: [DENY, `Message is infected with ${virus || 'UNKNOWN'}`] }
}

// handle a single clamd result line (annotate + reject decision). I/O-free so
// inheriting plugins can reuse it; returns next() args ([] = CONT). #3604
export function handle_clamd(connection, line) {
  if (!connection.transaction) return []
  const parsed = parse_clamd_result(line)
  if (parsed.kind === 'clean') {
    connection.transaction.results.add(this, { pass: 'clean', emit: true })
    return []
  }
  if (parsed.kind === 'size_limit') {
    connection.transaction.results.add(this, {
      err: 'INSTREAM size limit exceeded. Check StreamMaxLength in clamd.conf',
    })
    return []
  }
  if (parsed.kind === 'virus') {
    return classify_virus(this, connection, parsed.virus).next
  }
  connection.transaction.results.add(this, { err: `unknown result: '${line}'` })
  return defer_on_error(this.cfg, 'Error running virus scanner').next
}

function scan_against(plugin, connection, txn, host) {
  return new Promise((resolve) => {
    const { cfg } = plugin
    const socket = new net.Socket()
    net_utils.add_line_processor(socket)

    let connected = false
    let lastLine = ''
    let settled = false
    let scanTimer = null

    const settle = (outcome) => {
      if (settled) return
      settled = true
      clearTimeout(scanTimer)
      resolve(outcome)
    }

    socket.setTimeout((cfg.main.connect_timeout || 10) * 1000)

    socket.on('timeout', () => {
      // Only fires during the connection phase; we disable the socket timeout
      // after connect and switch to an absolute deadline (see below).
      socket.destroy()
      settle({ kind: 'connect_failed', reason: 'timeout' })
    })

    socket.on('error', (err) => {
      socket.destroy()
      settle({
        kind: connected ? 'post_connect_error' : 'connect_failed',
        reason: err.message,
      })
    })

    socket.on('connect', () => {
      connected = true
      // socket.setTimeout is an inactivity timer: every write during
      // message_stream.pipe() resets it, so it cannot bound the total scan
      // duration. Use an absolute deadline instead.
      socket.setTimeout(0)
      scanTimer = setTimeout(
        () => {
          settle({ kind: 'scan_timeout' })
          socket.destroy()
        },
        (cfg.main.timeout || 30) * 1000,
      )
      const hp = socket.address()
      const addressInfo = hp === null ? '' : ` ${hp.address}:${hp.port}`
      connection.logdebug(plugin, `connected to host${addressInfo}`)
      plugin
        .send_clamd_predata(socket)
        // pipe() throws if the stream is already being piped
        .then(() => txn.message_stream.pipe(socket, { clamd_style: true }))
        // the socket's 'error' handler settles the scan
        .catch((err) => socket.destroy(err))
    })

    socket.on('line', (line) => {
      connection.logprotocol(plugin, `C:${line.replace(/[^\x20-\x7e]/g, '')}`)
      lastLine = line.replace(/\r?\n/, '')
    })

    socket.on('end', () => settle({ kind: 'done', line: lastLine }))

    try {
      clamd_connect(socket, host)
    } catch (err) {
      socket.destroy()
      settle({ kind: 'connect_failed', reason: err.message })
    }
  })
}

function parse_clamd_result(line) {
  if (/^stream: OK/.test(line)) return { kind: 'clean' }
  const m = /^stream: (\S+) FOUND/.exec(line)
  if (m) return { kind: 'virus', virus: m[1] }
  if (/size limit exceeded/.test(line)) return { kind: 'size_limit' }
  return { kind: 'unknown' }
}

// Decide what to do with a virus name based on plugin config:
//   - tag: true means add the X-Haraka-Virus header alongside the action
//   - matched_exclusion: true means the skip_list rescued the message
function decide_virus_action(plugin, virus) {
  // A virus that matches a known category whose reject flag is off → pass + tag.
  if (
    virus &&
    plugin.rejectRE &&
    plugin.allRE.test(virus) &&
    !plugin.rejectRE.test(virus)
  ) {
    return { action: 'pass', tag: true }
  }
  if (!plugin.cfg.reject.virus) return { action: 'pass', tag: false }
  // skip_list_exclude wins over skip_list (forces a reject even if skip_list would match).
  if (plugin.skip_list_exclude.some((re) => re.test(virus))) {
    return { action: 'reject' }
  }
  for (const re of plugin.skip_list) {
    if (re.test(virus))
      return { action: 'pass', tag: true, matched_exclusion: true }
  }
  return { action: 'reject' }
}

export function should_check(connection) {
  if (!connection?.transaction) return false

  const { cfg } = this
  const { remote, notes, relaying } = connection
  const txn = connection.transaction

  const reasons = []
  if (cfg.check.authenticated === false && notes.auth_user)
    reasons.push('authed')
  if (cfg.check.relay === false && relaying) reasons.push('relay')
  if (cfg.check.local_ip === false && remote.is_local) reasons.push('local_ip')
  // A local IP is also a private IP. If the operator has opted into local_ip
  // checking, don't separately add a private_ip skip for the same connection.
  if (
    cfg.check.private_ip === false &&
    remote.is_private &&
    !(cfg.check.local_ip === true && remote.is_local)
  ) {
    reasons.push('private_ip')
  }

  for (const skip of reasons) txn.results.add(this, { skip })
  return reasons.length === 0
}

/**
 * Starts a zINSTREAM scan: the command, then a first chunk holding a Received header.
 * @param {import('node:net').Socket} socket
 * @returns {Promise<void>} settles once both are written
 */
export async function send_clamd_predata(socket) {
  const received = 'Received: from Haraka clamd plugin\r\n'
  const chunk = Buffer.alloc(received.length + 4)
  chunk.writeUInt32BE(received.length, 0)
  chunk.write(received, 4)
  await write(socket, 'zINSTREAM\0')
  await write(socket, chunk)
}

function write(socket, data) {
  return new Promise((resolve, reject) => {
    socket.write(data, (err) => (err ? reject(err) : resolve()))
  })
}

function clamd_connect(socket, host) {
  const ep = net_utils.endpoint(host, 3310)
  if (ep instanceof Error) throw ep
  if (ep.path) {
    socket.connect(ep.path)
  } else {
    socket.connect(ep.port, ep.host)
  }
}
