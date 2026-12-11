import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { describe, it } from 'node:test'

const require = createRequire(import.meta.url)

describe('package entry', () => {
  it('import() exposes the plugin', async () => {
    const plugin = await import('haraka-plugin-uribl')
    assert.equal(typeof plugin.register, 'function')
    assert.equal(typeof plugin.do_lookups, 'function')
    assert.equal(typeof plugin.resolver.resolve4, 'function')
  })

  it('require() returns the same module, as plugin loaders do', async () => {
    const plugin = require('haraka-plugin-uribl')
    const esm = await import('haraka-plugin-uribl')
    assert.equal(plugin.do_lookups, esm.do_lookups)
    assert.equal(plugin.resolver, esm.resolver)
  })

  it('rejects deep imports', async () => {
    await assert.rejects(import('haraka-plugin-uribl/config/uribl.ini'), {
      code: 'ERR_PACKAGE_PATH_NOT_EXPORTED',
    })
  })
})
