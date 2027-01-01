# Changelog

## 0.1.2 (2027-01-01)

- Fix `PureTds::Result#insert` returning `nil` when `client.query_options[:cache_rows]` is `false` (such as under Sequel).
- Improve bundled Sequel adapter: support RFC 3986 `puretds://` URIs and URI boolean/`encrypt` query parameters, drain blockless `Database#execute` calls cleanly before `ensure`, and avoid an extra `ATTENTION` round-trip on prepared single-value statements.

## 0.1.1 (2027-01-01)

- Preserve specific `LOGIN7` failure errors (such as SQL Server error `4060` when a requested database does not exist) instead of overwriting them with the trailing generic error `18456` (`"Login failed for user"`).

## 0.1.0 (2027-01-01)

- Initial release.
- Pure-Ruby `[MS-TDS]` 7.3, 7.4, and 8.0 client (`PureTds::Client`, `PureTds::Result`, `PureTds::Error`).
- Single-threaded TLS-in-Prelogin (`0x12`) framing and TDS 8.0 strict TLS (ALPN `tds/8.0`) with optional hostname/CA verification and `[MS-TDS]` 2.2.6.5 downgrade rejection.
- Azure SQL `ENVCHANGE` type-20 `US_VARCHAR` routing redirects and `FEDAUTH` access-token login.
- Full SQL Server 2022 data type and collation decoding (`BIGINT`..`TINYINT`, `BIT`, `REAL`/`FLOAT`, `DECIMAL`/`NUMERIC`, `MONEY`/`SMALLMONEY`, proleptic Gregorian `DATE`, `TIME(0..7)`, `SMALLDATETIME`, `DATETIME`, `DATETIME2(0..7)`, `DATETIMEOFFSET(0..7)`, `UNIQUEIDENTIFIER`, `CHAR`/`VARCHAR`/`TEXT` across all 5,500+ SQL Server 2022 collations including UTF-8, `NCHAR`/`NVARCHAR`/`NTEXT`, `BINARY`/`VARBINARY`/`IMAGE`, schema-bound `XML`, `UDT`, `VECTOR` `0xF5` `float32`/`float16`, `PLP` `MAX`, `NBCROW`, `SQL_VARIANT`, and `FOR BROWSE` `COLINFO` hidden columns).
- Fail-closed allowlist parsing across `PRELOGIN`, packet types, per-phase tokens, `ENVCHANGE` subtypes, collations, sub-type lengths, string encodings, and query options.
- Bounded streaming packet reader, `ALL_HEADERS` transaction-descriptor tracking, and `ATTENTION` (`0x06`) cancel/timeout recovery with `DONE_ATTN` race draining.
- First-class `Sequel` adapter (`sequel/adapters/pure_tds`) and optional `TinyTds` compatibility shim (`pure_tds/tiny_tds` and `pure_tds/compat`).
