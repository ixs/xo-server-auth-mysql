'use strict'

const { timingSafeEqual } = require('node:crypto')
const { readFile } = require('node:fs/promises')
const { isIP } = require('node:net')

const bcrypt = require('bcryptjs')
const mysql = require('mysql2/promise')
const crypt = require('unix-crypt-td-js')

const QUERY_TIMEOUT = 10_000
const PASSWORD_SCHEMES = ['bcrypt', 'SHA-512-crypt', 'DES', 'None']

const configurationSchema = {
  type: 'object',
  properties: {
    hostname: {
      description: 'DNS hostname of the MySQL server; it must match the TLS certificate',
      type: 'string',
      minLength: 1,
    },
    port: {
      description: 'MySQL server port',
      type: 'integer',
      minimum: 1,
      maximum: 65535,
      default: 3306,
    },
    credentials: {
      description: 'Credentials used to query the MySQL server',
      type: 'object',
      properties: {
        username: {
          description: 'Database username',
          type: 'string',
          minLength: 1,
        },
        password: {
          description: 'Database password',
          type: 'string',
        },
      },
      required: ['username'],
    },
    database: {
      description: 'Database to query',
      type: 'string',
      minLength: 1,
    },
    query: {
      description: `
SQL SELECT with one ? parameter for the supplied username. It must return
at most one row with columns named id, username, and password. id must be a
stable, unique user identifier; username must be the canonical database name.
For example: SELECT id, username, password FROM users WHERE username = ?
`.trim(),
      type: 'string',
      minLength: 1,
    },
    crypto_schema: {
      type: 'string',
      enum: PASSWORD_SCHEMES,
      enumNames: [
        'bcrypt',
        'SHA-512 crypt ($6$)',
        'DES (legacy Unix crypt)',
        'None (legacy plaintext)',
      ],
      default: 'bcrypt',
      description: 'Format of the stored user passwords',
    },
    insecureAuth: {
      description: 'Deprecated; must be disabled. Update old MySQL account authentication instead.',
      type: 'boolean',
      default: false,
    },
    tls: {
      description: 'TLS is required by default; disable it only on a trusted local connection',
      type: 'object',
      properties: {
        enabled: {
          description: 'Require TLS and verify the server certificate and hostname',
          type: 'boolean',
          default: true,
        },
        caFile: {
          description: 'Optional path to a PEM CA certificate readable by xo-server',
          type: 'string',
          minLength: 1,
        },
      },
    },
  },
  required: ['hostname', 'credentials', 'database', 'query', 'crypto_schema'],
}

const testSchema = {
  type: 'object',
  properties: {
    username: {
      description: 'User to authenticate',
      type: 'string',
      minLength: 1,
    },
    password: {
      description: 'Password of the user to authenticate',
      type: 'string',
      minLength: 1,
    },
  },
  required: ['username', 'password'],
}

const isNonEmptyString = value => typeof value === 'string' && value.length !== 0

function equalStrings(left, right) {
  const leftBuffer = Buffer.from(left)
  const rightBuffer = Buffer.from(right)
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer)
}

async function passwordMatches(password, hash, scheme) {
  switch (scheme) {
    case 'bcrypt':
      return !bcrypt.truncates(password) && bcrypt.compare(password, hash)
    case 'SHA-512-crypt':
      if (!hash.startsWith('$6$')) {
        throw new Error('MySQL authentication query must return a SHA-512 crypt ($6$) hash')
      }
      return require('@vlasky/shacrypt').verifyAsync(password, hash)
    case 'DES':
      return equalStrings(crypt(password, hash), hash)
    case 'None':
      return equalStrings(password, hash)
    default:
      throw new Error(`Unsupported password scheme: ${scheme}`)
  }
}

class AuthMySQL {
  constructor(xo) {
    this._xo = xo
    this._authenticate = this._authenticate.bind(this)
  }

  async configure(conf) {
    if (conf.insecureAuth) {
      throw new Error('insecureAuth is no longer supported; update the MySQL account authentication method')
    }
    if (!PASSWORD_SCHEMES.includes(conf.crypto_schema)) {
      throw new Error(`Unsupported password scheme: ${conf.crypto_schema}`)
    }

    const tls = conf.tls ?? {}
    if (tls.enabled === false && tls.caFile !== undefined) {
      throw new Error('A TLS CA file cannot be used when TLS is disabled')
    }
    if (tls.enabled !== false && isIP(conf.hostname) !== 0) {
      throw new Error('Verified TLS requires a DNS hostname; the MySQL driver cannot reliably verify IP addresses')
    }
    const ssl = tls.enabled === false
      ? undefined
      : {
          rejectUnauthorized: true,
          verifyIdentity: true,
          ...(tls.caFile === undefined ? {} : { ca: await readFile(tls.caFile) }),
        }

    if (conf.crypto_schema === 'SHA-512-crypt') {
      // An unavailable native addon must not prevent other schemes from loading.
      require('@vlasky/shacrypt')
    }

    this._conf = {
      connection: {
        host: conf.hostname,
        port: conf.port ?? 3306,
        user: conf.credentials.username,
        password: conf.credentials.password,
        database: conf.database,
        supportBigNumbers: true,
        bigNumberStrings: true,
        ...(ssl === undefined ? {} : { ssl }),
      },
      query: conf.query,
      scheme: conf.crypto_schema,
    }
  }

  load() {
    this._xo.registerAuthenticationProvider(this._authenticate)
  }

  unload() {
    this._xo.unregisterAuthenticationProvider(this._authenticate)
  }

  async test(credentials) {
    if (await this._verifyCredentials(credentials) === null) {
      throw new Error('could not authenticate user')
    }
  }

  async _authenticate(credentials) {
    const identity = await this._verifyCredentials(credentials)
    if (identity === null) {
      return null
    }

    const user = await this._xo.registerUser2('mysql', { user: identity })
    return { userId: user.id }
  }

  async _verifyCredentials({ username, password }) {
    if (!isNonEmptyString(username) || !isNonEmptyString(password)) {
      return null
    }
    if (this._conf === undefined) {
      throw new Error('MySQL authentication plugin is not configured')
    }

    const { connection: connectionOptions, query, scheme } = this._conf
    const connection = await mysql.createConnection(connectionOptions)
    let rows
    try {
      ;[rows] = await connection.execute({ sql: query, timeout: QUERY_TIMEOUT }, [username])
    } catch (error) {
      connection.destroy()
      throw error
    }
    await connection.end()

    if (!Array.isArray(rows)) {
      throw new Error('MySQL authentication query must return rows')
    }
    if (rows.length === 0) {
      return null
    }
    if (rows.length !== 1) {
      throw new Error('MySQL authentication query returned more than one user')
    }

    const row = rows[0]
    if (!isNonEmptyString(row.password)) {
      throw new Error('MySQL authentication query must return a non-empty password')
    }
    if (!(await passwordMatches(password, row.password, scheme))) {
      return null
    }

    const id = typeof row.id === 'number' && Number.isSafeInteger(row.id)
      ? String(row.id)
      : row.id
    if (!isNonEmptyString(id) || !isNonEmptyString(row.username)) {
      throw new Error('MySQL authentication query must return a stable id and canonical username')
    }
    return { id, name: row.username }
  }
}

exports.configurationSchema = configurationSchema
exports.testSchema = testSchema
exports.default = ({ xo } = {}) => new AuthMySQL(xo)
