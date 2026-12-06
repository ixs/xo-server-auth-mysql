'use strict'

const assert = require('node:assert/strict')
const { mkdtemp, readdir, rm, rmdir } = require('node:fs/promises')
const { tmpdir } = require('node:os')
const { join } = require('node:path')
const { test } = require('node:test')

const mysql = require('mysql2/promise')
const runCli = require('../src/test-cli')

function setup(t, storedPassword = 'user-secret') {
  const passwordPrompts = []
  const output = []
  const inputs = {
    'MySQL hostname': 'db.example.test',
    'Database username': 'reader',
    Database: 'accounts',
    'User query': 'SELECT id, username, password FROM users WHERE username = ?',
    'User to authenticate': 'Alice',
  }
  const prompts = {
    async confirm() {
      return false
    },
    async input({ message }) {
      assert.ok(Object.hasOwn(inputs, message), `unexpected input prompt: ${message}`)
      return inputs[message]
    },
    async number() {
      return 3306
    },
    async password(options) {
      passwordPrompts.push(options)
      return options.message === 'Database password' ? 'database-secret' : 'user-secret'
    },
    async select() {
      return 'None'
    },
  }

  t.mock.method(mysql, 'createConnection', async options => {
    assert.equal(options.password, 'database-secret')
    return {
      async execute(statement, values) {
        assert.deepEqual(values, ['Alice'])
        return [[{ id: 'database-1', username: 'Alice', password: storedPassword }], []]
      },
      async end() {},
      destroy() {},
    }
  })
  t.mock.method(console, 'log', (...args) => output.push(args.join(' ')))
  return { prompts, passwordPrompts, output }
}

test('masks both passwords and does not cache diagnostic configuration', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'xo-mysql-cli-'))
  const previousDirectory = process.cwd()
  process.chdir(dir)
  t.after(async () => {
    process.chdir(previousDirectory)
    await rm(join(dir, 'mysql.cache.conf'), { force: true })
    await rmdir(dir)
  })

  const { prompts, passwordPrompts, output } = setup(t)
  await runCli(prompts)

  assert.deepEqual(passwordPrompts.map(({ message, mask }) => ({ message, mask })), [
    { message: 'Database password', mask: '*' },
    { message: 'User password', mask: '*' },
  ])
  assert.deepEqual(output, ['Authentication successful'])
  assert.deepEqual(await readdir(dir), [])
})

test('reports invalid credentials instead of printing success', async t => {
  const { prompts, output } = setup(t, 'different-password')
  await assert.rejects(runCli(prompts), /could not authenticate user/)
  assert.deepEqual(output, [])
})

test('offers and verifies SHA-512 crypt hashes', async t => {
  const hash = '$6$usesomesalt$tE0KgLEAUJ2NKZp2AZD17j2tfDY/bn6UNZM3YDqqD01l2LEQrnW5fkRkyJlIt5c1VWuGTI0TUAezbjkywbXHP/'
  const { prompts, output } = setup(t, hash)
  prompts.select = async ({ choices }) => {
    assert.ok(choices.some(({ value }) => value === 'SHA-512-crypt'))
    return 'SHA-512-crypt'
  }
  prompts.password = async ({ message }) => message === 'Database password' ? 'database-secret' : 'test-password'

  await runCli(prompts)
  assert.deepEqual(output, ['Authentication successful'])
})
