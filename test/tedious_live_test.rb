# frozen_string_literal: true

require 'minitest/autorun'
require 'securerandom'
require 'pure_tds'
require_relative 'support/rds_config'

# Live SQL Server integration tests ported from tediousjs/tedious (test/integration/**).
class TediousLiveTest < Minitest::Test
  def self.env_config
    @env_config ||= PureTds::TestSupport::RdsConfig.load
  end

  def connect(database: nil, **overrides)
    config = self.class.env_config
    skip config[:skip_reason] if config[:skip_reason]

    PureTds::Client.new(
      {
        host: config[:host],
        port: config[:port],
        database: database || config[:database],
        username: config[:username],
        password: config[:password],
        encrypt: true,
        verify_certificate: !config[:ca_file].nil?,
        ca_file: config[:ca_file],
        login_timeout: 30,
        timeout: 30,
      }.merge(overrides),
    )
  end

  def test_datetime_rounding_and_all_sql_variant_subtypes
    client = connect
    row = client.execute(<<~SQL).each(timezone: :utc).first
      SELECT
        CAST('2027-01-01 23:59:59.999' AS DATETIME) AS dt_rollover,
        CAST('2027-01-01 23:59:59.990' AS DATETIME) AS dt_990,
        CAST('0001-01-01' AS DATE) AS d_min,
        CAST('9999-12-31' AS DATE) AS d_max,
        CAST(CAST(7 AS TINYINT) AS SQL_VARIANT) AS v_tiny,
        CAST(CAST(-7 AS SMALLINT) AS SQL_VARIANT) AS v_small,
        CAST(CAST(42 AS INT) AS SQL_VARIANT) AS v_int,
        CAST(CAST(9000000000 AS BIGINT) AS SQL_VARIANT) AS v_big,
        CAST(CAST(1.5 AS REAL) AS SQL_VARIANT) AS v_real,
        CAST(CAST(3.14159 AS FLOAT) AS SQL_VARIANT) AS v_float,
        CAST(CAST(12.34 AS DECIMAL(10,2)) AS SQL_VARIANT) AS v_dec,
        CAST(CAST(99.95 AS MONEY) AS SQL_VARIANT) AS v_money,
        CAST(CAST('2027-05-06' AS DATE) AS SQL_VARIANT) AS v_date,
        CAST(CAST('12:34:56.1234567' AS TIME(7)) AS SQL_VARIANT) AS v_time,
        CAST(CAST('2027-05-06 12:34:56.1234567' AS DATETIME2(7)) AS SQL_VARIANT) AS v_dt2,
        CAST(CAST('2027-05-06 12:34:56.1234567 +05:30' AS DATETIMEOFFSET(7)) AS SQL_VARIANT) AS v_dto,
        CAST(CAST('33221100-5544-7766-8899-AABBCCDDEEFF' AS UNIQUEIDENTIFIER) AS SQL_VARIANT) AS v_guid,
        CAST(0xDEADBEEF AS SQL_VARIANT) AS v_bin,
        CAST('abc' AS SQL_VARIANT) AS v_varchar,
        CAST(N'héllo 🚀' AS SQL_VARIANT) AS v_nvarchar,
        geography::STGeomFromText('LINESTRING(-122.360 47.656, -122.343 47.656)', 4326) AS geo
    SQL

    assert_equal Time.utc(2027, 1, 2, 0, 0, 0), row['dt_rollover']
    assert_equal 990_000, row['dt_990'].usec
    assert_equal Date.new(1, 1, 1, Date::GREGORIAN), row['d_min']
    assert_equal Date.new(9999, 12, 31, Date::GREGORIAN), row['d_max']
    assert_equal 7, row['v_tiny']
    assert_equal(-7, row['v_small'])
    assert_equal 42, row['v_int']
    assert_equal 9_000_000_000, row['v_big']
    assert_in_delta 1.5, row['v_real'], 0.001
    assert_in_delta 3.14159, row['v_float'], 1e-9
    assert_equal BigDecimal('12.34'), row['v_dec']
    assert_equal BigDecimal('99.95'), row['v_money']
    assert_equal Date.new(2027, 5, 6, Date::GREGORIAN), row['v_date']
    assert_equal 123_456_700, row['v_time'].nsec
    assert_equal 123_456_700, row['v_dt2'].nsec
    assert_equal 19_800, row['v_dto'].utc_offset
    assert_equal '33221100-5544-7766-8899-AABBCCDDEEFF', row['v_guid']
    assert_equal "\xDE\xAD\xBE\xEF".b, row['v_bin']
    assert_equal 'abc', row['v_varchar']
    assert_equal 'héllo 🚀', row['v_nvarchar']
    assert_kind_of String, row['geo']
    assert_equal Encoding::BINARY, row['geo'].encoding
    assert_operator row['geo'].bytesize, :>, 10
  ensure
    client&.close
  end

  def test_schema_bound_xml_column
    client = connect
    collection = "PureTdsXmlSchema_#{SecureRandom.hex(4)}"
    client.execute(<<~SQL).do
      CREATE XML SCHEMA COLLECTION [dbo].[#{collection}] AS
      N'<xsd:schema xmlns:xsd="http://www.w3.org/2001/XMLSchema">
          <xsd:element name="item" type="xsd:string"/>
        </xsd:schema>';
    SQL
    row = client.execute("SELECT CAST(N'<item>ok</item>' AS XML([dbo].[#{collection}])) AS doc").each.first
    assert_equal '<item>ok</item>', row['doc']
  ensure
    client&.execute("IF EXISTS (SELECT 1 FROM sys.xml_schema_collections WHERE name = '#{collection}') DROP XML SCHEMA COLLECTION [dbo].[#{collection}]")&.do if collection
    client&.close
  end

  def test_chinese_prc_ci_as_database_collation_cp936
    db_name = "__pure_tds_collation_#{SecureRandom.hex(4)}"
    admin = connect(database: 'master')
    admin.execute("CREATE DATABASE [#{db_name}] COLLATE Chinese_PRC_CI_AS").do
    admin.close

    client = connect(database: db_name)
    client.execute('CREATE TABLE dbo.collation_c (v VARCHAR(20), ch CHAR(10), t TEXT, nv NVARCHAR(20))').do
    client.execute("INSERT INTO dbo.collation_c VALUES (N'你好世界', N'中文', N'混合ASCII中文', N'你好🚀')").do
    row = client.execute('SELECT v, ch, t, nv FROM dbo.collation_c').each.first
    assert_equal '你好世界', row['v']
    assert_equal '中文      ', row['ch']
    assert_equal '混合ASCII中文', row['t']
    assert_equal '你好🚀', row['nv']
  ensure
    admin&.close unless admin.nil? || admin.closed?
    client&.close unless client.nil? || client.closed?
    cleanup = connect(database: 'master')
    if self.class.env_config[:host].end_with?('.rds.amazonaws.com')
      cleanup.execute("IF DB_ID('#{db_name}') IS NOT NULL EXEC msdb.dbo.rds_drop_database N'#{db_name}'").do
    else
      cleanup.execute("IF DB_ID('#{db_name}') IS NOT NULL DROP DATABASE [#{db_name}]").do
    end
    cleanup&.close
  end

  def test_browse_mode_for_browse_cursors_and_no_browsetable
    client = connect
    client.execute("CREATE TABLE #browse ([id] int PRIMARY KEY, [name] nvarchar(50)); INSERT INTO #browse VALUES (1, N'one'), (2, N'two')").do
    client.execute("CREATE TABLE #other ([id] int PRIMARY KEY, [title] nvarchar(50)); INSERT INTO #other VALUES (1, N'first')").do

    browse_result = client.execute('SELECT [name] FROM #browse ORDER BY [id] FOR BROWSE')
    browse_rows = browse_result.each
    assert_equal [{ 'name' => 'one' }, { 'name' => 'two' }], browse_rows
    assert_equal ['name'], browse_result.fields

    join_result = client.execute('SELECT b.[name], o.[title] FROM #browse b JOIN #other o ON o.[id] = b.[id] FOR BROWSE')
    assert_equal [{ 'name' => 'one', 'title' => 'first' }], join_result.each
    assert_equal %w[name title], join_result.fields

    expr_result = client.execute('SELECT [id] + 10 AS [shifted] FROM #browse ORDER BY [id] FOR BROWSE')
    assert_equal [{ 'shifted' => 11 }, { 'shifted' => 12 }], expr_result.each
    assert_equal ['shifted'], expr_result.fields

    cursor_result = client.execute("DECLARE @cursor int; EXEC sp_cursoropen @cursor OUTPUT, N'SELECT [id], [name] FROM #browse', 2, 8193; EXEC sp_cursorfetch @cursor, 2, 0, 2; EXEC sp_cursorclose @cursor")
    cursor_rows = cursor_result.each
    refute_empty cursor_rows

    no_browse = client.execute('SET NO_BROWSETABLE ON; SELECT [id], [name] AS [alias] FROM #browse ORDER BY [id]; SET NO_BROWSETABLE OFF')
    assert_equal [{ 'id' => 1, 'alias' => 'one' }, { 'id' => 2, 'alias' => 'two' }], no_browse.each
  ensure
    client&.close
  end

  def test_1024_columns_row_and_sparse_nbcrow
    client = connect
    col_defs = (1..1024).map { |i| "[c#{i}] INT NULL" }.join(', ')
    client.execute("CREATE TABLE #wide (#{col_defs})").do
    client.execute('INSERT INTO #wide ([c1], [c256], [c1024]) VALUES (1, 256, 1024)').do
    row = client.execute('SELECT * FROM #wide').each.first
    assert_equal 1024, row.length
    assert_equal 1, row['c1']
    assert_equal 256, row['c256']
    assert_equal 1024, row['c1024']
    assert_nil row['c512']
  ensure
    client&.close
  end

  def test_errors_metadata_multi_error_and_immediate_cancel
    messages = []
    client = connect(message_handler: ->(msg) { messages << msg })

    unique_err = assert_raises(PureTds::Error) do
      client.execute('CREATE TABLE #tu (id INT UNIQUE); INSERT #tu VALUES (1), (2), (3); INSERT #tu VALUES (2);').do
    end
    assert_equal 2627, unique_err.db_error_number

    not_null_err = assert_raises(PureTds::Error) do
      client.execute('CREATE TABLE #tn (id INT NOT NULL); INSERT #tn VALUES (NULL);').do
    end
    assert_equal 515, not_null_err.db_error_number

    drop_err = assert_raises(PureTds::Error) do
      client.execute('DROP PROCEDURE #nonexistentProc').do
    end
    assert_equal 3701, drop_err.db_error_number

    client.execute("CREATE PROCEDURE #testExtendedErrorInfo AS RAISERROR('test error message', 14, 42)").do
    ext_err = assert_raises(PureTds::Error) do
      client.execute('EXEC #testExtendedErrorInfo').do
    end
    assert_equal 50_000, ext_err.db_error_number
    assert_equal 42, ext_err.state
    assert_equal 14, ext_err.severity
    refute_empty ext_err.server_name
    assert_match(/\A#testExtendedErrorInfo/, ext_err.proc_name)
    assert_equal 1, ext_err.line_number

    messages.clear
    multi_err = assert_raises(PureTds::Error) do
      client.execute("PRINT 'before err'; RAISERROR('low', 5, 1); RAISERROR('high', 16, 2);").do
    end
    assert_equal ['before err', 'low'], messages.map(&:message)
    assert_equal 'high', multi_err.message
    assert_equal 16, multi_err.severity

    # Immediate cancel before reading tokens.
    pending = client.execute("SELECT 42, 'hello world'")
    assert pending.cancel
    refute client.sqlsent?
    assert_equal 1, client.execute('SELECT 1 AS ok').each.first['ok']
  ensure
    client&.close
  end

  def test_nested_transactions_savepoints_and_proc_rollback
    client = connect
    client.execute('CREATE TABLE #tx (id INT)').do
    client.execute('CREATE PROCEDURE #tx_proc AS BEGIN SET NOCOUNT ON; BEGIN TRANSACTION; INSERT INTO #tx VALUES (1); COMMIT TRANSACTION; END').do

    client.execute('BEGIN TRANSACTION').do
    client.execute('EXEC #tx_proc').do
    client.execute('SAVE TRANSACTION sp1').do
    client.execute('INSERT INTO #tx VALUES (2)').do
    client.execute('ROLLBACK TRANSACTION sp1').do
    assert_equal 1, client.execute('SELECT COUNT(*) AS n FROM #tx').each.first['n']
    client.execute('ROLLBACK TRANSACTION').do
    assert_equal 0, client.execute('SELECT COUNT(*) AS n FROM #tx').each.first['n']
  ensure
    client&.close
  end

  def test_tcp_nodelay_multi_packet_batch_latency
    client = connect
    # Warm up connection.
    client.execute('SELECT 1 AS n').each

    small_sql = 'SELECT 1 AS n'
    large_sql = "SELECT 1 AS n -- #{'X' * 6500}"

    small_times = 5.times.map do
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      client.execute(small_sql).each
      Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    end
    large_times = 5.times.map do
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      client.execute(large_sql).each
      Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    end

    delta_ms = ((large_times.min - small_times.min) * 1000.0)
    assert_operator delta_ms, :<, 35.0, "Expected no Nagle stall (min delta was #{delta_ms.round(1)}ms)"
  ensure
    client&.close
  end
end
