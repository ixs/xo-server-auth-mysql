'use strict'

const assert = require('node:assert/strict')
const { mkdtemp, readFile, rmdir, unlink, writeFile } = require('node:fs/promises')
const { tmpdir } = require('node:os')
const { join } = require('node:path')
const { test } = require('node:test')
const { pathToFileURL } = require('node:url')

const Ajv = require('ajv')
const bcrypt = require('bcryptjs')
const mysql = require('mysql2/promise')

const { configurationSchema, testSchema, default: createPlugin } = require('..')

const query = 'SELECT id, username, password FROM users WHERE username = ?'

function config(overrides = {}) {
  return {
    hostname: 'db.example.test',
    credentials: { username: 'reader', password: 'database-password' },
    database: 'accounts',
    query,
    crypto_schema: 'None',
    ...overrides,
  }
}

function harness(t) {
  const state = {
    rows: [{ id: 'database-1', username: 'Alice', password: 'correct' }],
    connections: [],
    registrations: [],
    providers: [],
    unregistered: [],
  }
  t.mock.method(mysql, 'createConnection', async options => {
    if (state.createError) {
      throw state.createError
    }
    const connection = { options, ended: false, destroyed: false }
    state.connections.push(connection)
    return {
      async execute(statement, values) {
        connection.statement = statement
        connection.values = values
        if (state.executeError) {
          throw state.executeError
        }
        return [state.rows, []]
      },
      async end() {
        connection.ended = true
        if (state.endError) {
          throw state.endError
        }
      },
      destroy() {
        connection.destroyed = true
      },
    }
  })

  const xo = {
    registerAuthenticationProvider(provider) {
      state.providers.push(provider)
    },
    unregisterAuthenticationProvider(provider) {
      state.unregistered.push(provider)
    },
    async registerUser2(provider, identity) {
      state.registrations.push({ provider, identity })
      return { id: 'xo-1' }
    },
  }
  return { plugin: createPlugin({ xo }), state }
}

async function load(plugin, options = config()) {
  await plugin.configure(options)
  plugin.load()
}

test('registers a provider using the stable database ID and canonical username', async t => {
  const { plugin, state } = harness(t)
  state.rows = [{ id: '18446744073709551615', username: 'Alice', password: 'correct' }]
  await load(plugin)
  const provider = state.providers[0]

  assert.deepEqual(await provider({ username: 'aLiCe', password: 'correct' }, { ip: '192.0.2.1' }), { userId: 'xo-1' })
  assert.deepEqual(state.registrations, [{
    provider: 'mysql',
    identity: { user: { id: '18446744073709551615', name: 'Alice' } },
  }])
  const connection = state.connections[0]
  assert.equal(connection.statement.sql, query)
  assert.equal(connection.statement.timeout, 10_000)
  assert.deepEqual(connection.values, ['aLiCe'])
  assert.deepEqual(connection.options.ssl, { rejectUnauthorized: true, verifyIdentity: true })
  assert.equal(connection.options.supportBigNumbers, true)
  assert.equal(connection.options.bigNumberStrings, true)
  assert.equal(connection.ended, true)
  assert.equal(connection.destroyed, false)

  plugin.unload()
  assert.deepEqual(state.unregistered, [provider])
})

test('verifies bcrypt and rejects passwords truncated at 72 UTF-8 bytes', async t => {
  const { plugin, state } = harness(t)
  const password = 'é'.repeat(36)
  state.rows[0].password = await bcrypt.hash(password, 4)
  await load(plugin, config({ crypto_schema: 'bcrypt' }))
  const provider = state.providers[0]

  assert.deepEqual(await provider({ username: 'Alice', password }), { userId: 'xo-1' })
  assert.equal(await provider({ username: 'Alice', password: 'incorrect' }), null)
  assert.equal(await provider({ username: 'Alice', password: password + 'é' }), null)
  assert.equal(state.registrations.length, 1)
})

test('supports existing DES and plaintext passwords without accepting incorrect passwords', async t => {
  for (const [scheme, stored] of [['DES', 'abJnggxhB/yWI'], ['None', 'password']]) {
    await t.test(scheme, async t => {
      const { plugin, state } = harness(t)
      state.rows[0].password = stored
      await load(plugin, config({ crypto_schema: scheme }))
      const provider = state.providers[0]

      assert.deepEqual(await provider({ username: 'Alice', password: 'password' }), { userId: 'xo-1' })
      assert.equal(await provider({ username: 'Alice', password: 'wrong' }), null)
      assert.equal(state.registrations.length, 1)
    })
  }
})

test('rejects missing, empty, and non-string credentials without connecting', async t => {
  const { plugin, state } = harness(t)
  await load(plugin)
  const provider = state.providers[0]

  for (const credentials of [
    { token: 'token' },
    { username: '', password: 'correct' },
    { username: 'Alice', password: '' },
    { username: null, password: 'correct' },
    { username: 'Alice', password: 42 },
  ]) {
    assert.equal(await provider(credentials, { ip: '192.0.2.1' }), null)
  }
  assert.equal(state.connections.length, 0)
  assert.equal(state.registrations.length, 0)
})

test('distinguishes a missing user from invalid or duplicate query results', async t => {
  const { plugin, state } = harness(t)
  await load(plugin)
  const provider = state.providers[0]
  const credentials = { username: 'Alice', password: 'correct' }

  state.rows = []
  assert.equal(await provider(credentials), null)
  state.rows = [{ password: 'correct' }, { password: 'correct' }]
  await assert.rejects(provider(credentials), /more than one user/)
  state.rows = { affectedRows: 1 }
  await assert.rejects(provider(credentials), /must return rows/)
  assert.equal(state.registrations.length, 0)
  assert.ok(state.connections.every(connection => connection.ended))
})

test('rejects malformed stored passwords and unsafe or missing identity fields', async t => {
  const { plugin, state } = harness(t)
  await load(plugin)
  const provider = state.providers[0]
  const credentials = { username: 'Alice', password: 'correct' }

  for (const row of [
    { id: 'database-1', username: 'Alice', password: null },
    { id: 'database-1', username: 'Alice', password: '' },
  ]) {
    state.rows = [row]
    await assert.rejects(provider(credentials), /non-empty password/)
  }
  for (const row of [
    { username: 'Alice', password: 'correct' },
    { id: Number.MAX_SAFE_INTEGER + 1, username: 'Alice', password: 'correct' },
    { id: 'database-1', username: '', password: 'correct' },
  ]) {
    state.rows = [row]
    await assert.rejects(provider(credentials), /stable id and canonical username/)
  }
  assert.equal(state.registrations.length, 0)

  state.rows = [{ id: 42, username: 'Alice', password: 'correct' }]
  await provider(credentials)
  assert.deepEqual(state.registrations[0].identity.user, { id: '42', name: 'Alice' })
})

test('tests credentials without registering an XO user', async t => {
  const { plugin, state } = harness(t)
  await plugin.configure(config())

  await plugin.test({ username: 'Alice', password: 'correct' })
  await assert.rejects(plugin.test({ username: 'Alice', password: 'wrong' }), /could not authenticate/)
  state.rows = []
  await assert.rejects(plugin.test({ username: 'Alice', password: 'correct' }), /could not authenticate/)
  assert.equal(state.registrations.length, 0)
})

test('enables certificate and hostname verification and reads a custom CA', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'xo-mysql-ca-'))
  const caFile = join(dir, 'ca.pem')
  await writeFile(caFile, 'test CA')
  t.after(async () => {
    await unlink(caFile)
    await rmdir(dir)
  })

  const { plugin, state } = harness(t)
  await load(plugin, config({ tls: { caFile } }))
  await state.providers[0]({ username: 'Alice', password: 'correct' })
  const { ssl } = state.connections[0].options
  assert.equal(ssl.rejectUnauthorized, true)
  assert.equal(ssl.verifyIdentity, true)
  assert.deepEqual(ssl.ca, await readFile(caFile))
})

test('requires a DNS hostname for verified TLS and permits an explicit TLS opt-out', async t => {
  const { plugin, state } = harness(t)
  await load(plugin)

  for (const hostname of ['127.0.0.1', '::1']) {
    await assert.rejects(plugin.configure(config({ hostname })), /requires a DNS hostname/)
  }
  await assert.rejects(
    plugin.configure(config({ tls: { enabled: false, caFile: '/unused.pem' } })),
    /CA file cannot be used/
  )

  await plugin.configure(config({ hostname: '127.0.0.1', tls: { enabled: false } }))
  await state.providers[0]({ username: 'Alice', password: 'correct' })
  assert.equal(state.connections[0].options.host, '127.0.0.1')
  assert.equal(state.connections[0].options.ssl, undefined)
})

test('preserves the working configuration when reconfiguration fails', async t => {
  const { plugin, state } = harness(t)
  await load(plugin)

  await assert.rejects(plugin.configure(config({ insecureAuth: true })), /insecureAuth is no longer supported/)
  await assert.rejects(plugin.configure(config({ crypto_schema: 'unknown' })), /Unsupported password scheme/)
  const dir = await mkdtemp(join(tmpdir(), 'xo-mysql-missing-ca-'))
  t.after(() => rmdir(dir))
  await assert.rejects(plugin.configure(config({ tls: { caFile: join(dir, 'missing.pem') } })), { code: 'ENOENT' })

  assert.deepEqual(await state.providers[0]({ username: 'Alice', password: 'correct' }), { userId: 'xo-1' })
  assert.equal(state.connections[0].options.host, 'db.example.test')
})

test('propagates database errors and destroys a failed query connection', async t => {
  const { plugin, state } = harness(t)
  await load(plugin)
  const provider = state.providers[0]
  const credentials = { username: 'Alice', password: 'correct' }

  const connectError = new Error('connection failed')
  state.createError = connectError
  await assert.rejects(provider(credentials), error => error === connectError)
  state.createError = undefined

  const queryError = new Error('query failed')
  state.executeError = queryError
  await assert.rejects(provider(credentials), error => error === queryError)
  assert.equal(state.connections[0].destroyed, true)
  assert.equal(state.connections[0].ended, false)
  assert.equal(state.registrations.length, 0)

  state.executeError = undefined
  const closeError = new Error('connection close failed')
  state.endError = closeError
  await assert.rejects(provider(credentials), error => error === closeError)
  assert.equal(state.registrations.length, 0)
})

test('applies configuration changes to the existing loaded provider', async t => {
  const { plugin, state } = harness(t)
  await load(plugin)
  const updatedQuery = query + ' AND enabled = 1'
  await plugin.configure(config({ hostname: 'new.example.test', query: updatedQuery, tls: { enabled: false } }))

  assert.deepEqual(await state.providers[0]({ username: 'Alice', password: 'correct' }), { userId: 'xo-1' })
  assert.equal(state.providers.length, 1)
  assert.equal(state.connections[0].options.host, 'new.example.test')
  assert.equal(state.connections[0].statement.sql, updatedQuery)
})

test('configuration and test schemas validate through XO-style Ajv settings', () => {
  const ajv = new Ajv({ strict: true, useDefaults: true })
    .addVocabulary(['$multiline', '$type', 'enumNames'])
  const validateConfig = ajv.compile(configurationSchema)
  const configuration = config()
  delete configuration.crypto_schema
  assert.equal(validateConfig(configuration), true)
  assert.equal(configuration.crypto_schema, 'bcrypt')
  assert.equal(validateConfig({ ...configuration, hostname: '' }), false)

  const validateTest = ajv.compile(testSchema)
  assert.equal(validateTest({ username: 'Alice', password: 'correct' }), true)
  assert.equal(validateTest({ username: 'Alice', password: '' }), false)
})

test('exports the factory and schemas through the XO CommonJS loader contract', async () => {
  const imported = (await import(pathToFileURL(require.resolve('..')).href)).default
  const { default: factory = imported, configurationSchema: configSchema, testSchema: schema } = imported

  assert.equal(typeof factory, 'function')
  assert.equal(configSchema, configurationSchema)
  assert.equal(schema, testSchema)
})
