# frozen_string_literal: true

require 'minitest/autorun'
require 'securerandom'
require 'sequel'
require 'pure_tds'
require_relative 'support/rds_config'

class LiveRdsTest < Minitest::Test
  DB_NAME = 'pure_tds_live_test'

  def self.env_config
    @env_config ||= PureTds::TestSupport::RdsConfig.load
  end

  def config
    self.class.env_config
  end

  def connect(database: 'master', **overrides)
    skip config[:skip_reason] if config[:skip_reason]
    options = {
      host: config[:host],
      port: config[:port],
      database: database,
      username: config[:username],
      password: config[:password],
      encrypt: true,
      timeout: 30,
      login_timeout: 30,
    }.merge(overrides)
    PureTds::Client.new(options)
  end

  def ensure_test_database!
    @db_ensured ||= begin
      admin = connect(database: 'master')
      begin
        admin.execute(<<~SQL).do
          IF DB_ID('#{DB_NAME}') IS NULL
            CREATE DATABASE [#{DB_NAME}];
        SQL
      ensure
        admin.close
      end
      true
    end
  end

  def test_tls_self_signed_and_invalid_credentials
    client = connect
    assert_equal 1, client.execute('SELECT 1 AS ok').each.first['ok']
    assert client.active?
    client.close
    assert client.closed?
    refute client.active?

    error = assert_raises(PureTds::Error) do
      connect(password: "wrong-#{SecureRandom.hex(8)}")
    end
    assert_equal 18_456, error.db_error_number
    assert_match(/login failed/i, error.message)
  end

  def test_tls_verified_with_ca_bundle
    skip 'PURE_TDS_TEST_CA_FILE not set' if config[:ca_file].nil? || config[:ca_file].empty?
    client = connect(verify_certificate: true, ca_file: config[:ca_file])
    row = client.execute('SELECT CAST(CONNECTIONPROPERTY(\'protocol_type\') AS NVARCHAR(40)) AS proto, (SELECT encrypt_option FROM sys.dm_exec_connections WHERE session_id = @@SPID) AS encrypted').each.first
    assert_equal 'TRUE', row['encrypted']
    client.close
  end

  def test_tds_80_strict_tls
    skip 'PURE_TDS_SKIP_TDS80=1' if ENV['PURE_TDS_SKIP_TDS80'] == '1'
    client = connect(tds_version: '8.0', verify_certificate: !config[:ca_file].to_s.empty?, ca_file: config[:ca_file])
    row = client.execute("SELECT protocol_version, encrypt_option FROM sys.dm_exec_connections WHERE session_id = @@SPID").each.first
    assert_equal 'TRUE', row['encrypt_option']
    assert_equal 134_217_728, row['protocol_version'] # 0x08000000
    client.close
  end

  def test_reconnect_to_created_database
    ensure_test_database!
    client = connect(database: DB_NAME)
    assert_equal DB_NAME, client.execute('SELECT DB_NAME() AS db').each.first['db']
    client.close
  end

  def test_all_sql_server_2022_data_types_round_trip
    ensure_test_database!
    client = connect(database: DB_NAME)
    table = "all_types_#{SecureRandom.hex(4)}"

    client.execute(<<~SQL).do
      CREATE TABLE [#{table}] (
        id INT IDENTITY(1,1) PRIMARY KEY,
        c_tinyint TINYINT,
        c_smallint SMALLINT,
        c_int INT,
        c_bigint BIGINT,
        c_bit BIT,
        c_real REAL,
        c_float FLOAT,
        c_decimal DECIMAL(38, 10),
        c_numeric NUMERIC(18, 4),
        c_money MONEY,
        c_smallmoney SMALLMONEY,
        c_date DATE,
        c_time0 TIME(0),
        c_time3 TIME(3),
        c_time7 TIME(7),
        c_smalldatetime SMALLDATETIME,
        c_datetime DATETIME,
        c_datetime2_0 DATETIME2(0),
        c_datetime2_6 DATETIME2(6),
        c_datetime2_7 DATETIME2(7),
        c_dto DATETIMEOFFSET(7),
        c_guid UNIQUEIDENTIFIER,
        c_char CHAR(6),
        c_varchar VARCHAR(50),
        c_varchar_max VARCHAR(MAX),
        c_nchar NCHAR(6),
        c_nvarchar NVARCHAR(50),
        c_nvarchar_max NVARCHAR(MAX),
        c_utf8 VARCHAR(100) COLLATE Latin1_General_100_CI_AS_SC_UTF8,
        c_cyrillic VARCHAR(50) COLLATE Cyrillic_General_CI_AS,
        c_japanese VARCHAR(50) COLLATE Japanese_CI_AS,
        c_binary BINARY(4),
        c_varbinary VARBINARY(16),
        c_varbinary_max VARBINARY(MAX),
        c_xml XML,
        c_text TEXT,
        c_ntext NTEXT,
        c_image IMAGE,
        c_variant SQL_VARIANT
      );
    SQL

    big_ascii = 'A' * 1_500_000
    big_unicode = '🚀' * 200_000
    binary_sample = "\x00\x01\x02\xFE\xFF".b
    big_binary_hex = '0x' + ('00FF' * 300_000) # 600 KB

    client.execute(<<~SQL).do
      INSERT INTO [#{table}] (
        c_tinyint, c_smallint, c_int, c_bigint, c_bit,
        c_real, c_float, c_decimal, c_numeric, c_money, c_smallmoney,
        c_date, c_time0, c_time3, c_time7,
        c_smalldatetime, c_datetime,
        c_datetime2_0, c_datetime2_6, c_datetime2_7,
        c_dto, c_guid,
        c_char, c_varchar, c_varchar_max,
        c_nchar, c_nvarchar, c_nvarchar_max,
        c_utf8, c_cyrillic, c_japanese,
        c_binary, c_varbinary, c_varbinary_max,
        c_xml, c_text, c_ntext, c_image, c_variant
      ) VALUES (
        255, -32768, -2147483648, -9223372036854775808, 1,
        123.5, 123.00000001, 1234567890123456789012345678.9012345678, -987654321.1234,
        -922337203685477.5808, 214748.3647,
        '1582-10-04', '15:45:01', '15:45:01.123', '04:20:00.2883215',
        '2078-06-05 04:20:00', '2010-01-01 12:34:56.123',
        '2027-01-01 08:00:00', '2027-01-01 08:00:00.123456', '9999-12-31 23:59:59.9999999',
        '1984-01-24 04:20:59.1234567 -05:00', '33221100-5544-7766-8899-AABBCCDDEEFF',
        'ab', 'hello', REPLICATE(CAST('A' AS VARCHAR(MAX)), 1500000),
        N'åä', N'😍こんにちは', REPLICATE(CAST(N'🚀' AS NVARCHAR(MAX)), 200000),
        N'UTF8-🚀-café', N'Привет мир', N'日本語テスト',
        0x000102FF, 0x000102FEFF, #{big_binary_hex},
        '<root><item id="1">val</item></root>',
        'legacy text', N'legacy ntext 😍', 0xDEADBEEF,
        CAST(42 AS INT)
      );
    SQL

    row = client.execute("SELECT *, CAST(c_guid AS VARCHAR(36)) AS c_guid_str FROM [#{table}]").each(timezone: :utc).first
    assert_equal 255, row['c_tinyint']
    assert_equal(-32_768, row['c_smallint'])
    assert_equal(-2_147_483_648, row['c_int'])
    assert_equal(-9_223_372_036_854_775_808, row['c_bigint'])
    assert_equal true, row['c_bit']
    assert_in_delta 123.5, row['c_real'], 0.001
    assert_in_delta 123.00000001, row['c_float'], 1e-12
    assert_equal BigDecimal('1234567890123456789012345678.9012345678'), row['c_decimal']
    assert_equal BigDecimal('-987654321.1234'), row['c_numeric']
    assert_equal BigDecimal('-922337203685477.5808'), row['c_money']
    assert_equal BigDecimal('214748.3647'), row['c_smallmoney']
    assert_equal Date.new(1582, 10, 4, Date::GREGORIAN), row['c_date']
    assert_equal 15, row['c_time0'].hour
    assert_equal 123_000_000, row['c_time3'].nsec
    assert_equal 288_321_500, row['c_time7'].nsec
    assert_equal Time.utc(2078, 6, 5, 4, 20, 0), row['c_smalldatetime']
    assert_equal Time.utc(2010, 1, 1, 12, 34, 56, 123_000), row['c_datetime']
    assert_equal Time.utc(2027, 1, 1, 8, 0, 0), row['c_datetime2_0']
    assert_equal 123_456_000, row['c_datetime2_6'].nsec
    assert_equal 999_999_900, row['c_datetime2_7'].nsec
    assert_equal(-18_000, row['c_dto'].utc_offset)
    assert_equal 123_456_700, row['c_dto'].nsec
    assert_equal row['c_guid_str'], row['c_guid']
    assert_equal 'ab    ', row['c_char']
    assert_equal 'hello', row['c_varchar']
    assert_equal big_ascii.bytesize, row['c_varchar_max'].bytesize
    assert_equal 'åä    ', row['c_nchar']
    assert_equal '😍こんにちは', row['c_nvarchar']
    assert_equal big_unicode.length, row['c_nvarchar_max'].length
    assert_equal 'UTF8-🚀-café', row['c_utf8']
    assert_equal 'Привет мир', row['c_cyrillic']
    assert_equal '日本語テスト', row['c_japanese']
    assert_equal "\x00\x01\x02\xFF".b, row['c_binary']
    assert_equal binary_sample, row['c_varbinary']
    assert_equal 600_000, row['c_varbinary_max'].bytesize
    assert_equal Encoding::BINARY, row['c_varbinary_max'].encoding
    assert_equal '<root><item id="1">val</item></root>', row['c_xml']
    assert_equal 'legacy text', row['c_text']
    assert_equal 'legacy ntext 😍', row['c_ntext']
    assert_equal "\xDE\xAD\xBE\xEF".b, row['c_image']
    assert_equal 42, row['c_variant']

    # Exercise SQL_VARIANT with other base types.
    variants = client.execute(<<~SQL).each.first
      SELECT
        CAST(CAST(12.34 AS DECIMAL(10, 2)) AS SQL_VARIANT) AS v_dec,
        CAST(N'var-🚀' AS SQL_VARIANT) AS v_nvar,
        CAST(CAST('33221100-5544-7766-8899-AABBCCDDEEFF' AS UNIQUEIDENTIFIER) AS SQL_VARIANT) AS v_guid,
        CAST(CAST('2027-01-01 08:00:00.1234567' AS DATETIME2(7)) AS SQL_VARIANT) AS v_dt2
    SQL
    assert_equal BigDecimal('12.34'), variants['v_dec']
    assert_equal 'var-🚀', variants['v_nvar']
    assert_equal '33221100-5544-7766-8899-AABBCCDDEEFF', variants['v_guid']
    assert_equal 123_456_700, variants['v_dt2'].nsec

    # Extreme DATE bounds (0001-01-01, 1582-10-15, 9999-12-31) and +05:30 offset.
    bounds = client.execute(<<~SQL).each.first
      SELECT
        CAST('0001-01-01' AS DATE) AS d_min,
        CAST('1582-10-15' AS DATE) AS d_greg,
        CAST('9999-12-31' AS DATE) AS d_max,
        CAST('2027-01-01 12:00:00 +05:30' AS DATETIMEOFFSET(0)) AS dto_pos,
        CAST('2027-01-01 12:00:00Z' AS DATETIMEOFFSET(0)) AS dto_utc
    SQL
    assert_equal Date.new(1, 1, 1, Date::GREGORIAN), bounds['d_min']
    assert_equal Date.new(1582, 10, 15, Date::GREGORIAN), bounds['d_greg']
    assert_equal Date.new(9999, 12, 31, Date::GREGORIAN), bounds['d_max']
    assert_equal 19_800, bounds['dto_pos'].utc_offset
    assert_equal 0, bounds['dto_utc'].utc_offset
  ensure
    client.execute("DROP TABLE IF EXISTS [#{table}]")&.do if table && client&.active?
    client&.close
  end

  def test_wide_nbcrow_sparse_nulls
    ensure_test_database!
    client = connect(database: DB_NAME)
    table = "nbcrow_#{SecureRandom.hex(4)}"
    col_defs = (1..24).map { |i| "c#{i} INT NULL" }.join(', ')
    client.execute("CREATE TABLE [#{table}] (#{col_defs})").do
    client.execute("INSERT INTO [#{table}] (c1, c12, c24) VALUES (1, 12, 24)").do
    row = client.execute("SELECT * FROM [#{table}]").each.first
    assert_equal 1, row['c1']
    assert_equal 12, row['c12']
    assert_equal 24, row['c24']
    (1..24).each do |i|
      assert_nil row["c#{i}"] unless [1, 12, 24].include?(i)
    end
  ensure
    client.execute("DROP TABLE IF EXISTS [#{table}]")&.do if table && client&.active?
    client&.close
  end

  def test_streaming_cancel_timeout_return_code_and_transactions
    ensure_test_database!
    client = connect(database: DB_NAME)
    table = "txn_#{SecureRandom.hex(4)}"
    client.execute("CREATE TABLE [#{table}] (id INT IDENTITY(1,1) PRIMARY KEY, name NVARCHAR(50))").do

    # Empty result still exposes fields.
    empty = client.execute("SELECT id, name FROM [#{table}] WHERE 1 = 0")
    assert_equal %w[id name], empty.fields
    assert_equal [], empty.each

    # insert + do + transaction rollback/commit descriptor tracking.
    new_id = client.execute("INSERT INTO [#{table}] (name) VALUES (N'committed')").insert
    assert_equal 1, new_id
    client.execute('BEGIN TRANSACTION').do
    client.execute("INSERT INTO [#{table}] (name) VALUES (N'rolled_back')").do
    assert_equal 2, client.execute("SELECT COUNT(*) AS n FROM [#{table}]").each.first['n']
    client.execute('ROLLBACK TRANSACTION').do
    assert_equal 1, client.execute("SELECT COUNT(*) AS n FROM [#{table}]").each.first['n']

    # Stored procedure RETURN status.
    proc_name = "p_ret_#{SecureRandom.hex(4)}"
    client.execute("CREATE PROCEDURE [#{proc_name}] AS BEGIN RETURN 42 END").do
    client.execute("EXEC [#{proc_name}]").do
    assert_equal 42, client.return_code

    # Stream 50,000 rows without caching.
    streamed = 0
    client.execute(<<~SQL).each(cache_rows: false, as: :array) { |_row| streamed += 1 }
      SELECT TOP (50000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS n
      FROM sys.all_columns a CROSS JOIN sys.all_columns b
    SQL
    assert_equal 50_000, streamed

    # Mid-stream cancel recovers connection cleanly.
    big_result = client.execute(<<~SQL)
      SELECT TOP (200000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS n
      FROM sys.all_columns a CROSS JOIN sys.all_columns b
    SQL
    seen = 0
    big_result.each(cache_rows: false) do |_row|
      seen += 1
      break if seen == 5
    end
    assert_equal 5, seen
    assert client.sqlsent?
    assert big_result.cancel
    refute client.sqlsent?
    assert_equal 99, client.execute('SELECT 99 AS alive').each.first['alive']
    client.close

    # Query timeout raises TimeoutError promptly.
    timeout_client = connect(database: DB_NAME, timeout: 2)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    assert_raises(PureTds::TimeoutError) do
      timeout_client.execute("WAITFOR DELAY '00:00:08'").do
    end
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    assert_operator elapsed, :<, 6.0
    timeout_client.close
  ensure
    if client&.active?
      client.execute("DROP PROCEDURE IF EXISTS [#{proc_name}]")&.do if proc_name
      client.execute("DROP TABLE IF EXISTS [#{table}]")&.do if table
      client.close
    end
  end

  def test_sequel_pure_tds_and_tinytds_shim
    ensure_test_database!
    table = :"seq_#{SecureRandom.hex(4)}"

    db = Sequel.connect(
      adapter: 'pure_tds',
      host: config[:host],
      port: config[:port],
      database: DB_NAME,
      user: config[:username],
      password: config[:password],
      encrypt: true,
      ansi: true,
    )
    run_sequel_assertions(db, table)
    db.disconnect

    require 'pure_tds/tiny_tds'
    shim_db = Sequel.connect(
      adapter: 'tinytds',
      host: config[:host],
      port: config[:port],
      database: DB_NAME,
      user: config[:username],
      password: config[:password],
      encrypt: true,
      connect_sqls: [
        'SET ANSI_DEFAULTS ON',
        'SET QUOTED_IDENTIFIER ON',
        'SET CURSOR_CLOSE_ON_COMMIT OFF',
        'SET IMPLICIT_TRANSACTIONS OFF',
      ],
    )
    run_sequel_assertions(shim_db, :"shim_#{SecureRandom.hex(4)}")
    shim_db.disconnect
  end

  def run_sequel_assertions(db, table)
    db.create_table(table) do
      primary_key :id
      column :name, 'nvarchar(100)'
      Integer :score
    end
    assert_includes db.tables, table
    schema = db.schema(table)
    assert_equal %i[id name score], schema.map(&:first)

    rows = (1..25).map { |i| [i == 1 ? "O'Reilly \\ 🚀" : "user_#{i}", i * 10] }
    db[table].import(%i[name score], rows)
    assert_equal 25, db[table].count
    assert_equal "O'Reilly \\ 🚀", db[table].where(score: 10).get(:name)
    assert_equal 10, db[table].order(:id).limit(10).offset(5).all.length

    db.transaction do
      db[table].insert(name: 'rollback_me', score: 999)
      raise Sequel::Rollback
    end
    assert_equal 25, db[table].count

    db.transaction do
      db[table].insert(name: 'outer', score: 1000)
      db.transaction(savepoint: true) do
        db[table].insert(name: 'inner_rb', score: 1001)
        raise Sequel::Rollback
      end
    end
    assert_equal 26, db[table].count

    view_name = :"v_#{table}"
    db.create_view(view_name, db[table].where(score: 10))
    assert_includes db.views, view_name
    assert_equal 1, db[view_name].count
    db.drop_view(view_name)

    sampled = db["SELECT name FROM [#{table}] TABLESAMPLE (100 PERCENT)"].all
    assert_kind_of Array, sampled
  ensure
    db.drop_view(view_name) rescue nil
    db.drop_table?(table)
  end

  def test_all_sql_server_2022_collations_in_allowlist
    client = connect(database: 'master')
    rows = client.execute(<<~SQL).each
      SELECT
        name,
        CAST(COLLATIONPROPERTY(name, 'LCID') AS INT) AS lcid,
        CAST(COLLATIONPROPERTY(name, 'CodePage') AS INT) AS code_page,
        CAST(COLLATIONPROPERTY(name, 'SortId') AS INT) AS sort_id
      FROM sys.fn_helpcollations()
    SQL
    assert_operator rows.length, :>, 5000

    expected_encodings = {
      0 => Encoding::US_ASCII,
      437 => Encoding::IBM437,
      850 => Encoding::IBM850,
      874 => Encoding::Windows_874,
      932 => Encoding::Windows_31J,
      936 => Encoding::GBK,
      949 => Encoding::CP949,
      950 => Encoding::Big5,
      1250 => Encoding::Windows_1250,
      1251 => Encoding::Windows_1251,
      1252 => Encoding::Windows_1252,
      1253 => Encoding::Windows_1253,
      1254 => Encoding::Windows_1254,
      1255 => Encoding::Windows_1255,
      1256 => Encoding::Windows_1256,
      1257 => Encoding::Windows_1257,
      1258 => Encoding::Windows_1258,
      65_001 => Encoding::UTF_8,
    }

    rows.each do |row|
      info = row['lcid']
      info |= PureTds::Collation::UTF8_FLAG if row['code_page'] == 65_001
      collation_bytes = [info, row['sort_id']].pack('VC')
      expected = expected_encodings.fetch(row['code_page'])
      actual = PureTds::Collation.encoding_for(collation_bytes)
      assert_equal expected, actual, "Collation #{row['name']} (lcid=0x#{row['lcid'].to_s(16)}, sort_id=#{row['sort_id']}, cp=#{row['code_page']})"
    end
  ensure
    client&.close
  end

  def test_login_with_nonexistent_database_preserves_error_4060
    error = assert_raises(PureTds::Error) do
      connect(database: 'pure_tds_nonexistent_db_4060_check')
    end
    assert_equal 4060, error.db_error_number
    assert_match(/Cannot open database/i, error.message)
  end

  def test_insert_identity_with_cache_rows_false_and_blockless_sequel_execute
    ensure_test_database!
    table = "pure_tds_insert_#{Process.pid}_#{rand(10_000)}"
    client = connect(database: DB_NAME)
    client.execute("CREATE TABLE [#{table}] (id INT IDENTITY(1,1) PRIMARY KEY, name NVARCHAR(50))").do
    client.query_options[:cache_rows] = false
    inserted_id = client.execute("INSERT INTO [#{table}] (name) VALUES (N'alpha')").insert
    assert_equal 1, inserted_id

    db = Sequel.connect(
      adapter: :pure_tds,
      host: config[:host],
      port: config[:port],
      user: config[:username],
      password: config[:password],
      database: DB_NAME,
      ca_file: config[:ca_file],
      encrypt: true,
    )
    second_id = db[table.to_sym].insert(name: 'beta')
    assert_equal 2, second_id
    db.execute("INSERT INTO [#{table}] (name) VALUES (N'gamma')")
    assert_equal 3, db[table.to_sym].count
  ensure
    db&.disconnect
    client&.execute("IF OBJECT_ID('[#{table}]', 'U') IS NOT NULL DROP TABLE [#{table}]")&.do rescue nil
    client&.close
  end
end
