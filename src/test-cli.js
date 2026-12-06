#!/usr/bin/env node
'use strict'

const { default: createPlugin } = require('./index')

async function main(prompts) {
  const { confirm, input, number, password, select } = prompts ?? await import('@inquirer/prompts')
  const tlsEnabled = await confirm({ message: 'Require verified TLS?', default: true })
  const config = {
    hostname: await input({ message: 'MySQL hostname', required: true }),
    port: await number({ message: 'MySQL port', default: 3306, min: 1, max: 65535, required: true }),
    credentials: {
      username: await input({ message: 'Database username', required: true }),
      password: await password({ message: 'Database password', mask: '*' }),
    },
    database: await input({ message: 'Database', required: true }),
    query: await input({
      message: 'User query',
      default: 'SELECT id, username, password FROM users WHERE username = ?',
      required: true,
    }),
    crypto_schema: await select({
      message: 'Password format',
      choices: [
        { name: 'bcrypt', value: 'bcrypt' },
        { name: 'SHA-512 crypt ($6$)', value: 'SHA-512-crypt' },
        { name: 'DES (legacy Unix crypt)', value: 'DES' },
        { name: 'None (legacy plaintext)', value: 'None' },
      ],
    }),
    tls: { enabled: tlsEnabled },
  }

  if (tlsEnabled) {
    const caFile = await input({ message: 'CA certificate path (leave empty for system CAs)' })
    if (caFile) {
      config.tls.caFile = caFile
    }
  }

  const plugin = createPlugin()
  await plugin.configure(config)
  await plugin.test({
    username: await input({ message: 'User to authenticate', required: true }),
    password: await password({
      message: 'User password',
      mask: '*',
      validate: value => value.length > 0 || 'A password is required',
    }),
  })
  console.log('Authentication successful')
}

if (require.main === module) {
  main().catch(error => {
    console.error(error.message)
    process.exitCode = 1
  })
}

module.exports = main
