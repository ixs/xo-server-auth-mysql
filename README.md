# xo-server-auth-mysql

MySQL authentication plugin for Xen Orchestra. After a successful login, XO
binds the database user to an XO user through its `mysql` authentication
provider. User creation and merging follow the XO server's settings.

## Installation

Use the latest Node.js LTS supported by Xen Orchestra (Node.js 18 or later is
required by this plugin). Until a package is published to npm, install from Git:

```sh
npm install --global 'github:ixs/xo-server-auth-mysql#master'
```

XO must be able to discover the installation directory. Compare
`npm root --global` with `plugins.lookupPaths` in the XO server configuration;
add the directory if necessary, preserving any other paths you need. Restart XO
and configure and enable the `auth-mysql` plugin in the web interface.

## Configuration

Use a dedicated database account with read-only access to the required columns.
The query must have one `?` parameter for the login name and return at most one
row with these columns:

- `id`: a non-empty, stable, unique user ID, as a string or integer. Do not
  reuse IDs for different users.
- `username`: the user's canonical, non-empty name in the database.
- `password`: the user's non-empty stored password or hash.

For example:

```sql
SELECT id, username, password FROM users WHERE username = ? AND enabled = 1
```

Use aliases when the database uses different column names. Ensure the login
name is unique under the database's collation. Filter out disabled users in the
query; also revoke existing XO sessions when disabling an account. XO's
`createUserOnFirstSignin` and `authentication.mergeProvidersUsers` settings
control user creation and conflicts with existing XO users.

Choose the password format matching the database:

- `bcrypt` is recommended for new deployments. Passwords longer than 72 UTF-8
  bytes are rejected rather than silently truncated.
- `SHA-512-crypt` verifies Unix crypt `$6$` hashes, using the salt and rounds
  stored in each hash. Passwords containing NUL or exceeding 511 UTF-8 bytes
  are rejected. The full 1,000-999,999,999 rounds range is supported; high
  round counts can consume substantial CPU and thread-pool resources during
  login.
- `DES` (traditional Unix crypt) and `None` (plaintext) are legacy formats.
  Migrate the database to bcrypt and then change the plugin configuration; do
  not relabel existing hashes without migrating them.

The SHA-512 crypt implementation uses a native Node.js addon. If a compatible
prebuilt binary is unavailable (for example, on Debian 12), installation
compiles it from source and requires a C/C++ toolchain, Python, and `make`.
Install scripts must be allowed to run for this fallback. If they are disabled
and no compatible binary is available, selecting `SHA-512-crypt` fails; other
password formats remain available.

TLS and server certificate **and hostname** verification are enabled by
default. Use a DNS hostname that matches the certificate; IP literals are
rejected with TLS because the MySQL driver cannot reliably verify their
identity. If the CA is not in the system trust store, set `tls.caFile` to a PEM
CA certificate readable by the XO process. Disabling TLS is an explicit opt-out
for trusted local connections only; credentials and query results may otherwise
be exposed on the network.

## Upgrading from 0.0.1

Update the query to return the stable `id` and canonical `username` columns as
well as `password`. Existing `None` and `DES` configurations remain selectable,
but should be migrated to bcrypt. Configure TLS or explicitly disable it for a
trusted local connection. The old `insecureAuth` option is no longer supported;
disable or remove it and update the database account to use a supported MySQL
authentication method.

The old diagnostic CLI saved database credentials in `./mysql.cache.conf`.
The new CLI does not use or delete that file; remove any old copies securely.
Database credentials configured through XO are stored with XO's plugin
configuration, so protect access to the XO server and its data store.

## Diagnostic CLI

Run `xo-server-auth-mysql` to enter the connection settings and test a user's
credentials. Both passwords are masked and no configuration is written to
disk. The test verifies credentials without creating an XO user.

## Development

```sh
npm ci
npm test
npm pack
```

The unit tests do not require a MySQL server. No separate build step is required.

## License

Based on [xo-server-auth-ldap](https://github.com/vatesfr/xen-orchestra/tree/master/packages/xo-server-auth-ldap).

AGPL3 © Andreas Thienemann
