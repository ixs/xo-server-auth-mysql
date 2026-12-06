'use strict'

const assert = require('node:assert/strict')
const { execFileSync } = require('node:child_process')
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
const defaultSha512Hash = '$6$usesomesalt$tE0KgLEAUJ2NKZp2AZD17j2tfDY/bn6UNZM3YDqqD01l2LEQrnW5fkRkyJlIt5c1VWuGTI0TUAezbjkywbXHP/'
const maxLengthSha512Hash = '$6$rounds=1000$salt$lZ.wFK7OAdCcgvqIPhZyOij9xOymdmsD2RSyI29dHomGqgMZ9GKPsU9sDQoDKrlHKdS4ij3VGXJFyNkz/Tn4M0'
const maxUtf8Sha512Hash = '$6$rounds=1000$salt$CW2AqqA2nyTTZ6uGtLZI/D6EvlMmIfC9drB1GO3k6dYOOGlcwsdu2OjeHWpgdGfvrsoh6CbotsT/2NtR3milk/'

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

test('verifies SHA-512 crypt hashes with their stored salt and rounds', async t => {
  const { plugin, state } = harness(t)
  await load(plugin, config({ crypto_schema: 'SHA-512-crypt' }))
  const provider = state.providers[0]
  const vectors = [
    {
      name: 'default rounds',
      password: 'test-password',
      hash: defaultSha512Hash,
    },
    {
      name: 'custom rounds',
      password: 'test-password',
      hash: '$6$rounds=10000$usesomesalt$GEgzSqsS4Cu3ND5KU80mPq.VWFPZhyY1xLrhuTiQb0p3BPa7Ebl0Qbzfif2B5/ehFQw81z0Q5r6rU4uG0vg/g0',
    },
    {
      name: 'UTF-8 password',
      password: 'päss😊',
      hash: '$6$rounds=1000$somesalt$E1kVT0C2Os6L.jhaHnvmUeERrVzouoNyh2Bn8.BOXV0U5Gm5aTdvqXMyP7yIY6lSShcptLFcgpZiKdC63QKaq0',
    },
    {
      name: '64-byte password',
      password: 'a'.repeat(64),
      hash: '$6$rounds=1000$salt$KsDeVR2dr6X8AtaDF2ZNMO8gghRA2ybZCqzZFSDds4tZW2X0nEeIuXN9z8Nxpy5b06YvmMAVStdmr9hZ3HFlC.',
    },
    {
      name: 'empty salt',
      password: 'test-password',
      hash: '$6$$S334v9uvydPoOjKklDsNDrVOnaWy9h7QFnMmtQ.zF5DX1exgjq2htdwSntW7LFyf7SmHhxtYdft48nmc9XsmB0',
    },
    {
      name: 'maximum password length',
      password: 'a'.repeat(511),
      hash: maxLengthSha512Hash,
    },
    {
      name: 'maximum UTF-8 password length',
      password: 'é'.repeat(255) + 'a',
      hash: maxUtf8Sha512Hash,
    },
  ]

  for (const { name, password, hash } of vectors) {
    await t.test(name, async () => {
      state.rows[0].password = hash
      assert.deepEqual(await provider({ username: 'Alice', password }), { userId: 'xo-1' })
      assert.equal(await provider({ username: 'Alice', password: password.slice(0, -1) + 'x' }), null)
    })
  }
  assert.equal(state.registrations.length, vectors.length)
})

test('rejects SHA-512 crypt passwords that would be truncated', async t => {
  const { plugin, state } = harness(t)
  state.rows[0].password = maxLengthSha512Hash
  await load(plugin, config({ crypto_schema: 'SHA-512-crypt' }))
  const provider = state.providers[0]

  assert.equal(await provider({ username: 'Alice', password: 'a'.repeat(512) }), null)
  state.rows[0].password = maxUtf8Sha512Hash
  assert.equal(await provider({ username: 'Alice', password: 'é'.repeat(255) + 'ax' }), null)
  state.rows[0].password = defaultSha512Hash
  assert.equal(await provider({ username: 'Alice', password: 'test-password\0suffix' }), null)
  assert.equal(state.registrations.length, 0)
})

test('does not cap maximum SHA-512 crypt rounds before rejecting an invalid password', async t => {
  const { plugin, state } = harness(t)
  state.rows[0].password = '$6$rounds=999999999$salt$' + '.'.repeat(86)
  await load(plugin, config({ crypto_schema: 'SHA-512-crypt' }))

  assert.equal(await state.providers[0]({ username: 'Alice', password: 'invalid\0password' }), null)
  assert.equal(state.registrations.length, 0)
})

test('supports SHA-512 crypt hashes above one million rounds without blocking the event loop', async t => {
  const { plugin, state } = harness(t)
  state.rows[0].password = '$6$rounds=1000001$salt$V8y0mf9qi9VVeddeH8R7CinYcCf8CjZERJS7wE0Xzu4qo8M6NLm/ai7RnVB4AbRaTJneDohCru5/CKBWxAjqX1'
  await load(plugin, config({ crypto_schema: 'SHA-512-crypt' }))

  let finished = false
  const authentication = state.providers[0]({ username: 'Alice', password: 'test-password' })
    .then(result => {
      finished = true
      return result
    })
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(finished, false)
  assert.deepEqual(await authentication, { userId: 'xo-1' })
})

test('rejects malformed or non-SHA-512 stored hashes', async t => {
  const { plugin, state } = harness(t)
  await load(plugin, config({ crypto_schema: 'SHA-512-crypt' }))
  const provider = state.providers[0]
  const credentials = { username: 'Alice', password: 'test-password' }

  for (const hash of [
    '$5$usesomesalt$NDvkGydcvmUgoYOUNq18kNqyjHBBCae3NsfDgL1DIV9',
    'test-password',
  ]) {
    state.rows[0].password = hash
    await assert.rejects(provider(credentials), /must return a SHA-512 crypt/)
  }
  for (const hash of ['$6$broken', '$6$rounds=oops$salt$hash']) {
    state.rows[0].password = hash
    await assert.rejects(provider(credentials), /valid SHA-256 crypt or SHA-512 crypt hash|malformed rounds/)
  }
  assert.equal(state.registrations.length, 0)
})

test('other formats still load when the SHA-512 addon is unavailable', () => {
  const script = `
    const assert = require('node:assert/strict')
    const Module = require('node:module')
    const originalLoad = Module._load
    Module._load = function (request, ...args) {
      if (request === '@vlasky/shacrypt') throw new Error('addon unavailable')
      return originalLoad.call(this, request, ...args)
    }
    const mysql = require('mysql2/promise')
    mysql.createConnection = async () => ({
      execute: async () => [[{ id: '1', username: 'Alice', password: 'correct' }]],
      end: async () => {},
    })
    const plugin = require('.').default()
    const config = {
      hostname: 'db.example.test',
      credentials: { username: 'reader' },
      database: 'accounts',
      query: 'SELECT id, username, password FROM users WHERE username = ?',
      crypto_schema: 'None',
    }
    ;(async () => {
      await plugin.configure(config)
      await plugin.test({ username: 'Alice', password: 'correct' })
      await assert.rejects(plugin.configure({ ...config, crypto_schema: 'SHA-512-crypt' }), /addon unavailable/)
      await plugin.test({ username: 'Alice', password: 'correct' })
    })().catch(error => {
      console.error(error)
      process.exitCode = 1
    })
  `
  execFileSync(process.execPath, ['-e', script], { cwd: join(__dirname, '..') })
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
  assert.equal(validateConfig({ ...configuration, crypto_schema: 'SHA-512-crypt' }), true)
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
