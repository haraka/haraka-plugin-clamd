import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { describe, it } from 'node:test'

const require = createRequire(import.meta.url)

describe('package entry', () => {
  it('import() exposes the plugin', async () => {
    const plugin = await import('haraka-plugin-clamd')
    assert.equal(typeof plugin.register, 'function')
    assert.equal(typeof plugin.clamd_data_post, 'function')
    assert.equal(typeof plugin.handle_clamd, 'function')
  })

  it('require() returns the same module, as plugin loaders do', async () => {
    const plugin = require('haraka-plugin-clamd')
    const esm = await import('haraka-plugin-clamd')
    assert.equal(plugin.handle_clamd, esm.handle_clamd)
  })

  it('rejects deep imports', async () => {
    await assert.rejects(import('haraka-plugin-clamd/config/clamd.ini'), {
      code: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    })
  })
})
