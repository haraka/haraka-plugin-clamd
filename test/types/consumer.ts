import net from 'node:net'

import * as clamd from 'haraka-plugin-clamd'

const sent: Promise<void> = clamd.send_clamd_predata(new net.Socket())

const hooks: Array<(...args: any[]) => unknown> = [
  clamd.register,
  clamd.clamd_data,
  clamd.clamd_data_post,
  clamd.handle_clamd,
]

// @ts-expect-error needs a socket
clamd.send_clamd_predata()

export { sent, hooks }
