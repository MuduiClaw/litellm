# Database settings to a pool endpoint

The crate has two layers, like `redis-resolve`

- `interpret` is the layer both hosts share: the final url a host connects with in, a `litellm_db::ConnectOptions` out, under the `Overlay` the host sets on top. It asks the server about TLS where it has to. The Python host calls it through `DatabaseEndpoint.resolve` in python-bridge, with the url as the operator spelled it and the Rust share of the connection budget, so no endpoint rule lives in Python. That url is never Prisma's rendering of it. `litellm/proxy/db/prisma_url.py` respells a copy at each place a url is handed to Prisma, and nothing writes that copy back to `DATABASE_URL`
- `resolve` is the gateway's own layer, one call like `redis-resolve`'s. It turns `general_settings` and the `DATABASE_*` variables into the writer and read replica locations and runs each through the same code as `interpret`. The Python host assembles its url in `litellm/proxy/db/db_url_settings.py` for Prisma, so only a Rust host calls this layer
- `resolve` takes the host's `SecretResolver`, the one type that reads the environment, the secret manager and OIDC. Python reads every `DATABASE_*` variable and both token auth toggles straight from `os.environ`, so they are read from `secrets.environment()`, which on the gateway is the process environment under the config's `environment_variables`. A name Python reads with `get_secret` goes through `secrets.get_secret`. Never read the environment by iterating it, because a secret manager cannot be listed
- An `Overlay` says, per limit, whether the host's value replaces what the url pins (`Rule::OverUrl`) or is only the default (`Rule::UnderUrl`). The gateway's writer puts the configured pool size, pool timeout, connect timeout and socket timeout over the url and its replica puts them under. The Python host puts only its connection share over the url. A connect timeout nothing sets is Prisma's 5s on both hosts, `PRISMA_CONNECT_TIMEOUT_SECONDS`

- The writer comes from `general_settings.database_url`, then `DATABASE_URL`, then `DATABASE_HOST`, `DATABASE_PORT`, `DATABASE_USER` or `DATABASE_USERNAME`, `DATABASE_PASSWORD`, `DATABASE_NAME` and `DATABASE_SCHEMA`. The read replica comes from `DATABASE_URL_READ_REPLICA`, then `DATABASE_HOST_READ_REPLICA` with each `*_READ_REPLICA` field falling back to the writer's variable. No writer means no database, which is `Ok(None)`
- No setting name is spelled twice. The `fields!` macro in `src/location.rs` declares `Fields` and asks for each field by name, `DATABASE_<FIELD>` for the writer and `DATABASE_<FIELD>_READ_REPLICA` for the replica, so a field is its variable and only the exact upper case name is read, like the proxy. An empty variable is unset. `Key` in `src/source/query.rs` is every url query key the crate reads, so a variant is its parameter, and `Query` holds the pairs a url wrote and reads a key as its last value that is not empty. The `general_settings` keys are typed fields of `litellm_config::GeneralSettings`. An error or an ignored setting takes its name from the field or the variant
- An `os.environ/` reference in the config is already resolved by `config-load` before this crate sees it, so nothing here strips the prefix
- Precedence follows `proxy_cli.py`. On the writer the configured pool size, pool timeout, connect timeout and socket timeout replace what the URL pins. On the replica what the URL pins wins. `max_idle_connection_lifetime` on a URL wins on both
- TLS is read in both dialects. libpq's `verify-full` and `sslrootcert` mean the same as Prisma's `sslmode=require` with `sslaccept=strict` and `sslcert`. libpq's `verify-ca` checks the chain without the hostname, which Prisma cannot say, so a url has to reach this crate in the spelling the operator wrote. `sslmode=prefer` with strict verification asks the server once with a Postgres `SSLRequest` and pins `verify-full` or `disable`, and a server that cannot be reached counts as offering TLS
- `sslcert` keeps its Prisma CA meaning with shared settings or a historical `sslrootcert`/verifying-mode rewrite. An explicit `sslkey`, or a libpq-only TLS option such as `sslsni` with no quaint-only settings, identifies a libpq client certificate. psycopg retains it and may use libpq's default private key. The pool and Prisma refuse that identity. The existing PKCS#12 input stays separate.
- The Prisma boundary hands Rust the url as the operator wrote it. `quaint::connect_options` reads it with the `url` crate, which quaint parses with too, and projects the unsettled request into quaint settings. A chain-only check also verifies the hostname, and only the CA used by that request is pinned, against the server the url names. A url with credentials and no host is left alone, since quaint refuses it
- The psycopg boundary hands Rust the url Prisma connects with and renders `libpq::ConnectOptions`. Credentials and query values are percent-encoded except for the bytes RFC 3986 calls unreserved, so libpq never reads a `+` as a space. The fragment is dropped, since libpq reads it as query text. Repeated keys keep their order. The legacy reader consumes the first nonempty SSL mode.
- psycopg takes settled TLS from the same probe as the pool. Verification without a file renders as verify-full with sslrootcert=system. A url quaint cannot read is refused with a message that carries no part of it, since libpq echoes such a url, password included. A standalone job without the bridge may pass a queryless URL through.
- PgBouncer renders typed `pgbouncer::ConnectOptions` with its runtime CA path. The upstream mode and CA come from the pool options. PgBouncer requires a file for verification and refuses client identities and mandatory channel binding.
- libpq's `sslmode=require` with an `sslrootcert` checks only the chain, as `verify-ca` does. This crate checks the chain and the host there, a narrowing kept on purpose, because the Prisma rewrite gives quaint the same url as `sslaccept=strict`, which checks both, and every client must verify the same server the same way
- libpq's `sslmode=allow` (plaintext first, TLS if the server insists) reads as `prefer` on purpose. sqlx 0.9 connects `PgSslMode::Allow` in plaintext and never moves to TLS (`// FIXME: Implement ALLOW` in sqlx-postgres `src/connection/tls.rs`), so a pool given `Allow` is refused by a server that only accepts TLS, which Prisma and psycopg reach. `prefer` reaches every server `allow` reaches. Pass `Allow` once sqlx implements it
- A chain-only check takes a CA file. Verification against system roots includes the host. libpq spells those roots `sslrootcert=system`; quaint can name a file `system` with `sslcert`.
- Both dialects are read into one `Requested` at parse time. The last sslaccept verifies unless it says accept_invalid_certs, including a blank last value. A pinned Prisma key wins over its libpq counterpart. An unknown mode such as `allow` means `prefer` unless it asks for verification, in which case it requires TLS
- Only quaint's `sslmode=prefer&sslaccept=strict` and equivalent inputs such as a bare `sslrootcert` need a server answer. `probe::settle` sends one SSLRequest on TCP and treats an unreachable server as offering TLS. When Prisma retires, require verified TLS for these inputs and remove the probe
- The pool projects its options from settled `Tls`. A socket directory settles without asking. A TCP `?host=` overrides the authority on the URL port for settlement, pool connections, and Prisma CA pinning. The pool refuses host lists
- An error names the setting it came from and never the URL, because the URL carries the password
- A setting the pool cannot carry is returned in `Database::ignored` for the host to log. Only a malformed value, a non-PostgreSQL scheme or a token auth toggle fails

## Which program defines what DATABASE_URL means

| Who reads DATABASE_URL | Program whose reading is the truth | How a match is proven |
| --- | --- | --- |
| Prisma (Python host) | quaint, which parses with the `url` crate | Read the rewritten url back with `Url::query_pairs` in a Rust test |
| Native pool (both hosts) | The same database, user and TLS Prisma reads from the same url | The same `url` crate parse, compared field by field |
| psycopg migrations | libpq `PQconninfoParse` | psycopg `conninfo_to_dict` on the rewritten url |
| PgBouncer | libpq for the upstream connection, PgBouncer for the ini | Parse the generated ini and the pooled url |
| The `options` value | The Postgres server (`pg_split_opts`, `ParseLongOption`) | Unit tests that cite the Postgres source |

Python's `urlsplit` is not in the table on purpose. It can be the old leg of a port PR's comparison, never the definition of a url's meaning.

When readers disagree, an operator's url is accepted only when every program that reads it in that deployment accepts it. The Python host always runs Prisma, so a url Prisma refuses (for example `postgresql://u@/db?host=/run/postgresql`, a socket url with no host, which libpq accepts) is refused there. The gateway follows the same rule, so it never accepts a config the Python proxy cannot boot with.

## Differences between the two hosts on purpose

| Setting | Python host | Rust gateway |
| --- | --- | --- |
| `IAM_TOKEN_DB_AUTH`, `AZURE_POSTGRESQL_AUTH` | Mints a token and refreshes it | `Error::TokenAuth`, since nothing in Rust mints one yet. The gateway logs it and runs without a pool |
| `sslidentity`, `sslpassword` | Read in Python and passed as `Overlay::client_identity`, PEM | The gateway passes none, so they are ignored with a warning and no client certificate is sent |
| Configured statement, lock and idle-in-transaction timeouts | Appended to the `options` text unless a regex finds the setting there | Added unless the parsed `options` already set it, so a quoted setting still wins and an unreadable `options` still gets the timeouts |
| `DATABASE_DISABLE_PREPARED_STATEMENTS` with `pgbouncer=false` on the URL | The URL wins | Statements stay unnamed |
| `database_extra_connection_params`, `DATABASE_MAX_IDLE_CONNECTION_LIFETIME` | Read | Not read |
| A replica `connection_limit` that is not a positive integer | Left for Prisma to judge | `Error::Invalid` |
