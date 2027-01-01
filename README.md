# PureTds

Pure-Ruby implementation of the Microsoft Tabular Data Stream (`[MS-TDS]`) 7.3, 7.4, and 8.0 wire protocol for Microsoft SQL Server and Azure SQL.

Zero C extensions. Zero FreeTDS. Zero native build dependencies.

## Quickstart

Add `pure_tds` to your `Gemfile` (Ruby `>= 3.1`; only runtime dependency is `bigdecimal`):

```ruby
gem 'pure_tds'
```

### Direct API

```ruby
require 'pure_tds'

client = PureTds::Client.new(
  host: 'sql.example.com',
  port: 1433,
  database: 'mydb',
  username: 'app_user',
  password: 'secret',
  encrypt: true,
  verify_certificate: true,
  ca_file: '/path/to/ca-bundle.pem', # optional; defaults to system trust store
)

result = client.execute('SELECT id, name FROM users WHERE active = 1')
result.each(cache_rows: false) do |row|
  puts "#{row['id']}: #{row['name']}"
end

# Non-query DML
affected = client.execute('UPDATE users SET active = 0 WHERE id = 42').do

# Insert returning SCOPE_IDENTITY()
new_id = client.execute("INSERT INTO users (name) VALUES (N'Alice')").insert

# Mid-stream cancel
large = client.execute('SELECT TOP 1000000 * FROM big_table')
large.each(cache_rows: false, first: true) { |row| p row }
large.cancel

client.close
```

### Sequel Adapter

```ruby
require 'sequel'

db = Sequel.connect(
  adapter: 'pure_tds',
  host: 'sql.example.com',
  port: 1433,
  database: 'mydb',
  user: 'app_user',
  password: 'secret',
  encrypt: true,
)

db[:users].where(active: true).order(:id).limit(10).all
```

### TDS 8.0 Strict TLS

```ruby
client = PureTds::Client.new(
  host: 'sql2022.example.com',
  username: 'app_user',
  password: 'secret',
  tds_version: '8.0',
  verify_certificate: true,
)
```

### Azure SQL Entra ID Access Token (`FEDAUTH`)

```ruby
client = PureTds::Client.new(
  host: 'myserver.database.windows.net',
  database: 'mydb',
  azure: true,
  access_token: entra_id_access_token,
)
```

## Reasons to Switch

- **Zero native dependencies** — No C extensions, no FreeTDS, no `freetds-dev`, and no precompiled platform binary mismatches. Installs identically on macOS, Linux (`x86_64` / `arm64`), Alpine musl, slim containers, and serverless runtimes.
- **Battle-tested against `tiny_tds` and `tedious` test suites** — Passes the upstream `rails-sqlserver/tiny_tds` test suite (`SchemaTest`, `ClientTest` including `MiniToxiproxy` network-fault scenarios, `ResultTest`, and `ThreadTest`), ported `tedious` (Node.js TDS reference driver) wire-protocol and live SQL Server integration tests, and a dedicated FreeTDS segfault/CVE regression suite against live SQL Server 2022.
- **Faster than C `tiny_tds`** — Pure-Ruby non-blocking socket/TLS I/O (`IO.select` + `exception: false`) never holds the Ruby GVL during TCP connect or reads, and streaming `PLP` / row decoding avoids C-to-Ruby FFI allocation churn. Even without YJIT, `pure_tds` is **2.1x faster** than C `tiny_tds 3.4.1` (FreeTDS `1.4.24`) on live 50,000-row streaming reads, **1.41x–1.83x faster** on local `NVARCHAR(MAX)` `PLP` decoding, and **1.35x faster** on `Sequel` queries; with `--yjit`, it beats C `tiny_tds` across every live AWS RDS SQL Server 2022 workload tested (**3.4x faster** on streaming reads, **1.8x faster** on 2 MiB `NVARCHAR(MAX)` round-trips, and **1.6x faster** on `Sequel` `.all`).
- **Memory-safe, fail-closed allowlist parsing** — Built on closed allowlists for `PRELOGIN` options, packet types, per-phase TDS tokens (`LOGIN7` vs tabular result streams), `ENVCHANGE` subtypes, column types, sub-type wire lengths, string encodings, and all 5,500+ SQL Server 2022 collations. Immune to C buffer overflows, 32-bit `tds_alloc_row()` row-size integer wraparounds, out-of-bounds column writes, `GHSA-6qc3-w694-frp6` (split `RETURNVALUE` UAF), `GHSA-rm75-mh42-v7pr` (`> 255` nullable-column stack overflows), single-chunk allocation bombs, and `[MS-TDS]` 2.2.6.5 `PRELOGIN` encryption downgrade attacks.
- **Modern SQL Server & Azure SQL protocol support** — Supports TDS `7.3`, `7.4` (single-threaded TLS-in-Prelogin `UNIXSocket.pair` pump with zero background threads), and `8.0` (strict TLS 1.3 with ALPN `tds/8.0`), Azure `ENVCHANGE` type-20 routing redirects, Entra ID `FEDAUTH` tokens, all SQL Server data types (including proleptic Gregorian `DATE`, exact Rational 100ns `TIME`/`DATETIME2`/`DATETIMEOFFSET`, `SQL_VARIANT`, schema-bound `XML`, `UDT`, `VECTOR` `0xF5` `float32`/`float16`, `PLP`, `NBCROW`), and SQL Server 2019+ UTF-8 collations.

## Migrating from TinyTds

### Option 1: Drop-in Shim (Zero Code Changes)

Require `pure_tds/tiny_tds` before loading `sequel` or existing `TinyTds` callers:

```ruby
require 'pure_tds/tiny_tds'
require 'sequel'

# Existing TinyTds::Client callers and Sequel's :tinytds adapter now run on PureTds.
db = Sequel.connect(adapter: 'tinytds', host: '...', user: '...', password: '...', database: '...')
```

For scripts or test suites that execute `require 'tiny_tds'` directly, add `-I<gem>/lib/pure_tds/compat` to Ruby's load path (`pure_tds/compat/tiny_tds` sets `PureTds::Client.default_tds_version = '7.3'` to match `tiny_tds`'s exact default).

### Option 2: Direct Migration

- Replace `require 'tiny_tds'` with `require 'pure_tds'`.
- Replace `TinyTds::Client` with `PureTds::Client` and `TinyTds::Error` with `PureTds::Error` (`ConnectionError`, `TimeoutError`, and `ProtocolError` all inherit from `PureTds::Error`).
- In Sequel, switch `adapter: 'tinytds'` to `adapter: 'pure_tds'`.

### Key Differences & Limitations

- **Encryption fails closed by default** — `encrypt: true` is the default and rejects `ENCRYPT_OFF`, `ENCRYPT_NOT_SUP`, omitted, duplicate, or unknown `PRELOGIN` encryption responses before sending `LOGIN7` or credentials. Pass `encrypt: false` for local unencrypted servers, `encrypt: :optional` for opportunistic encryption, and `verify_certificate: true` / `ca_file:` for strict hostname-verified TLS.
- **Default TDS version is `7.4`** — `'7.3'`, `'7.4'`, and `'8.0'` are supported. (The `pure_tds/compat` load-path shim defaults to `'7.3'` for `tiny_tds` parity.)
- **No `freetds.conf` required** — Pass `host:` and `port:` (or `dataserver: 'host:port'`) directly.
- **Strict allowlists** — Unknown option keys or values (`:encrypt`, `:packet_size`, `:as`, `:timezone`) raise `ArgumentError`; unknown collations, `ENVCHANGE` subtypes, unexpected phase tokens, or invalid string byte sequences raise `PureTds::ProtocolError` rather than falling back or silently replacing bytes.
- **Limitations** — Kerberos / GSSAPI integrated Windows authentication is not supported (requires native libraries); SQL authentication and Azure Entra ID `FEDAUTH` access tokens are supported. Execution uses `SQL_BATCH` (`0x01`) semantics matching `TinyTds` (binary client-side `RPC` parameter binding and `BCP` bulk-copy streams are out of scope for `0.1.0`).

## Benchmarks

Run head-to-head benchmarks against real C `tiny_tds` (`3.4.1` / FreeTDS `1.4.24`) in an isolated comparison bundle (`tmp/bench_bundle`):

```bash
bundle exec rake bench         # Both local loopback wire and live AWS RDS benchmarks
bundle exec rake bench:local   # Zero-RTT loopback TDS wire decoding throughput
bundle exec rake bench:live    # Live AWS RDS SQL Server 2022 over TLS
```

Measured on Ruby 3.4.7 (macOS arm64) vs `tiny_tds` `3.4.1` / FreeTDS `1.4.24` (lower is faster):

| Workload | `tiny_tds` (C) | `pure_tds` | `pure_tds` (`--yjit`) | YJIT / C |
| --- | ---: | ---: | ---: | ---: |
| Local: 50,000 narrow rows (`as: :hash`) | 70.5 ms | 164.4 ms | 72.0 ms | 1.02x |
| Local: 50,000 narrow rows (`as: :array`) | 70.1 ms | 162.8 ms | 71.4 ms | 1.02x |
| Local: 20,000 12-col mixed rows (`as: :hash`) | 165.6 ms | 461.6 ms | 304.9 ms | 1.84x |
| Local: 10 x 2 MiB `NVARCHAR(MAX)` PLP | 256.3 ms | 140.2 ms | 135.1 ms | 0.53x |
| Live RDS: 100 x `SELECT 1` | 4601.6 ms | 4899.2 ms | 4442.3 ms | 0.97x |
| Live RDS: 10 x 1,000 mixed rows (`as: :hash`) | 1000.0 ms | 980.1 ms | 957.0 ms | 0.96x |
| Live RDS: 50,000-row stream (`as: :array`) | 382.2 ms | 182.6 ms | 112.0 ms | 0.29x |
| Live RDS: 2 MiB `NVARCHAR(MAX)` round-trip | 1683.1 ms | 2523.5 ms | 944.1 ms | 0.56x |
| Live RDS: `Sequel` 2,000-row `.all` | 262.1 ms | 194.5 ms | 160.4 ms | 0.61x |

*Note: after replacing silent encoding replacement with strict `valid_encoding?` checks across all string decodes, local `10 x 2 MiB` PLP measured `164.7 ms` vs `238.6 ms` (`0.69x`), narrow array `72.8 ms` vs `68.9 ms` (`1.06x`), narrow hash `75.7 ms` vs `68.0 ms` (`1.11x`), and wide mixed `328.2 ms` vs `164.0 ms` (`2.00x`).*

## Test Coverage

All test suites and ephemeral AWS RDS SQL Server 2022 lifecycle steps run as `rake` tasks:

```bash
bundle install
bundle exec rake test            # Offline unit, protocol, collation, TLS, tedious unit, and security tests
bundle exec rake test:security   # FreeTDS segfault / memory-corruption & downgrade regression suite
bundle exec rake rds:up          # Provision (or reuse) an AWS RDS SQL Server 2022 Express instance (.rds.json)
bundle exec rake rds:status      # Check RDS instance status and endpoint
bundle exec rake test:live       # PureTds live RDS tests (TDS 8.0, CA TLS, all types, Sequel, all collations)
bundle exec rake test:tedious    # Ported tedious unit & live SQL Server integration tests
bundle exec rake test:tiny_tds   # Upstream rails-sqlserver/tiny_tds test suite via PureTds + MiniToxiproxy
bundle exec rake test:all        # Run test, test:security, test:live, test:tedious, and test:tiny_tds
bundle exec rake rds:down        # Tear down the RDS instance and security group
```

Latest `bundle exec rake test:all` results on live AWS RDS SQL Server 2022 Express (`db.t3.small`, exit `0`):

| Suite | Runs | Assertions | Failures | Errors | Skips |
| --- | ---: | ---: | ---: | ---: | ---: |
| `rake test` | 48 | 340 | 0 | 0 | 0 |
| `rake test:security` | 13 | 126 | 0 | 0 | 0 |
| `rake test:live` | 9 | 5,635 | 0 | 0 | 0 |
| `rake test:tedious:unit` | 7 | 55 | 0 | 0 | 0 |
| `rake test:tedious:live` | 8 | 69 | 0 | 0 | 0 |
| `rake test:tiny_tds` | 117 | 529 | 0 | 0 | 2 |

Highlights:
- **`rake test:live`** verifies TDS 8.0 strict TLS (ALPN `tds/8.0`), RDS CA-verified TLS, all SQL Server 2022 data types, `Sequel` (`:pure_tds` and `:tinytds` shim), and every collation in `sys.fn_helpcollations()` (5,500+ collations matched against the allowlist).
- **`rake test:tiny_tds`** runs upstream `rails-sqlserver/tiny_tds` (`SchemaTest`, `ClientTest` with network-failure tests via pure-Ruby `MiniToxiproxy`, `ResultTest`, and `ThreadTest`). The 2 skips are managed-AWS-RDS platform restrictions (`LOGINPROPERTY('sa', ...)` where RDS renames `sa` to `rdsa`, and raw local-disk `BACKUP DATABASE TO DISK = 'C:\Users\Public\tinytdstest.bak'`).
- **`rake test:tedious`** covers `tedious` wire-protocol parsing (`ENVCHANGE` packet-size bounds, `US_VARCHAR` routing redirects, `COLINFO` hidden columns, `VECTOR` `0xF5`, 1-byte packet framing, `PRELOGIN` downgrade matrix) and live SQL Server behavior (`DATETIME` rounding, all `SQL_VARIANT` subtypes, `geography` UDT, schema-bound `XML`, `Chinese_PRC_CI_AS` `CP936`, `FOR BROWSE` / `sp_cursoropen` / `SET NO_BROWSETABLE ON`, 1,024-column `SELECT *`, extended error metadata, nested transactions/savepoints, and `TCP_NODELAY` multi-packet latency).
- **`rake test:security`** exercises real loopback TCP servers against 32-bit `tds_alloc_row()` row-size wraparounds, out-of-bounds row column lengths, `GHSA-6qc3-w694-frp6` fragmented `RETURNVALUE` tokens, `GHSA-rm75-mh42-v7pr` `> 255` nullable columns, `PLP`/`IMAGE`/`SQL_VARIANT`/`FEATUREEXTACK`/`COLMETADATA` allocation bombs, and `[MS-TDS]` 2.2.6.5 `PRELOGIN` encryption downgrades (asserting zero credential bytes sent).

`test:live`, `test:tedious`, and `test:tiny_tds` automatically read `.rds.json` written by `rake rds:up` (or fall back to `PURE_TDS_TEST_HOST`, `PURE_TDS_TEST_PORT`, `PURE_TDS_TEST_USER`, `PURE_TDS_TEST_PASSWORD`, and `PURE_TDS_TEST_CA_FILE`).

## Copyright

MIT License. Copyright (c) 2027 Seamus Abshere (`seamus@abshere.net`). See [LICENSE](LICENSE).
