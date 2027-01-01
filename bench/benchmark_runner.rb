# frozen_string_literal: true

require 'json'
require 'socket'
require 'sequel'
require_relative '../test/support/rds_config'

module PureTdsBench
  module_function

  def run!
    driver = ARGV[0] || 'pure_tds'
    mode = ARGV[1] || 'local'

    case driver
    when 'tiny_tds'
      require 'tiny_tds'
      client_class = TinyTds::Client
      sequel_adapter = 'tinytds'
    when 'pure_tds'
      require_relative '../lib/pure_tds'
      client_class = PureTds::Client
      sequel_adapter = 'pure_tds'
    else
      abort "Unknown driver #{driver.inspect}"
    end

    results =
      case mode
      when 'local'
        run_local_benchmarks(driver, client_class)
      when 'live'
        run_live_benchmarks(driver, client_class, sequel_adapter)
      else
        abort "Unknown benchmark mode #{mode.inspect}"
      end

    puts "BENCH_JSON:#{JSON.generate(results)}"
  end

  def time_ms
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    yield
    (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000.0
  end

  def run_local_benchmarks(driver, client_class)
    narrow_count = Integer(ENV.fetch('BENCH_NARROW_COUNT', '50000'))
    wide_count = Integer(ENV.fetch('BENCH_WIDE_COUNT', '20000'))
    plp_iterations = 10
    plp_chars = Integer(ENV.fetch('BENCH_PLP_CHARS', '1048576'))
    port = Integer(ENV.fetch('BENCH_LOCAL_PORT'))

    opts = { host: '127.0.0.1', port: port, username: 'u', password: 'p', timeout: 30 }
    opts[:encrypt] = false if driver == 'pure_tds'
    client = client_class.new(opts)

    # Warm up
    client.execute('SELECT NARROW').each(as: :hash, cache_rows: false) { |_row| nil }
    GC.start

    narrow_hash_ms = time_ms do
      count = 0
      client.execute('SELECT NARROW').each(as: :hash, cache_rows: false) { |_row| count += 1 }
      raise "narrow hash mismatch #{count}" unless count == narrow_count
    end

    narrow_array_ms = time_ms do
      count = 0
      client.execute('SELECT NARROW').each(as: :array, cache_rows: false) { |_row| count += 1 }
      raise "narrow array mismatch #{count}" unless count == narrow_count
    end

    wide_hash_ms = time_ms do
      count = 0
      client.execute('SELECT WIDE').each(as: :hash, cache_rows: false) { |_row| count += 1 }
      raise "wide hash mismatch #{count}" unless count == wide_count
    end

    plp_ms = time_ms do
      plp_iterations.times do
        seen = 0
        client.execute('SELECT PLP').each(as: :array, cache_rows: false) { |row| seen = row[0].bytesize }
        raise "plp mismatch #{seen}" unless seen == plp_chars
      end
    end

    client.close
    {
      'local_narrow_50k_hash_ms' => narrow_hash_ms.round(2),
      'local_narrow_50k_array_ms' => narrow_array_ms.round(2),
      'local_wide_20k_12col_hash_ms' => wide_hash_ms.round(2),
      'local_plp_10x2mb_ms' => plp_ms.round(2),
    }
  end

  def run_live_benchmarks(driver, client_class, sequel_adapter)
    config = PureTds::TestSupport::RdsConfig.require_live!
    opts = {
      host: config[:host],
      port: config[:port],
      database: config[:database],
      username: config[:username],
      password: config[:password],
      timeout: 30,
      login_timeout: 30,
    }
    opts[:encrypt] = true if driver == 'pure_tds'
    opts[:ca_file] = config[:ca_file] if driver == 'pure_tds' && config[:ca_file]
    opts[:verify_certificate] = !config[:ca_file].nil? if driver == 'pure_tds'

    client = client_class.new(opts)
    client.execute('SET TEXTSIZE 2147483647').do

    # Ensure deterministic benchmark table
    client.execute(<<~SQL).do
      IF OBJECT_ID('dbo.bench_items', 'U') IS NULL
      BEGIN
        CREATE TABLE dbo.bench_items (
          id INT PRIMARY KEY,
          score BIGINT,
          ratio FLOAT,
          amount DECIMAL(18, 4),
          label NVARCHAR(64),
          created_on DATE
        );
        INSERT INTO dbo.bench_items (id, score, ratio, amount, label, created_on)
        SELECT TOP (2000)
          n, n * 100, n * 1.25, CAST(n AS DECIMAL(18,4)) / 3.0,
          CONCAT(N'item_row_', n), DATEADD(day, n % 365, '2026-01-01')
        FROM (
          SELECT ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS n
          FROM sys.all_columns a CROSS JOIN sys.all_columns b
        ) s;
      END
    SQL

    client.execute(<<~SQL).do
      IF OBJECT_ID('dbo.bench_lob', 'U') IS NULL
        CREATE TABLE dbo.bench_lob (id INT IDENTITY(1,1) PRIMARY KEY, body NVARCHAR(MAX));
      TRUNCATE TABLE dbo.bench_lob;
    SQL

    # Warm up
    client.execute('SELECT 1 AS n').each

    point_ms = time_ms do
      100.times { client.execute('SELECT 1 AS n').each }
    end

    scan_1k_ms = time_ms do
      10.times { client.execute('SELECT TOP (1000) * FROM dbo.bench_items ORDER BY id').each(as: :hash, cache_rows: true) }
    end

    stream_50k_ms = time_ms do
      count = 0
      client.execute(<<~SQL).each(as: :array, cache_rows: false) { |_row| count += 1 }
        SELECT TOP (50000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS n
        FROM sys.all_columns a CROSS JOIN sys.all_columns b
      SQL
      raise "stream count mismatch #{count}" unless count == 50_000
    end

    big_text = 'A' * 1_048_576 # 2 MiB in UTF-16LE
    lob_ms = time_ms do
      id = client.execute("INSERT INTO dbo.bench_lob (body) VALUES (N'#{big_text}')").insert
      fetched = nil
      client.execute("SELECT body FROM dbo.bench_lob WHERE id = #{id}").each(as: :array, cache_rows: false) { |row| fetched = row[0] }
      raise "lob size mismatch #{fetched&.length}" unless fetched&.length == big_text.length
    end
    client.close

    sequel_opts = {
      adapter: sequel_adapter,
      host: config[:host],
      port: config[:port],
      database: config[:database],
      user: config[:username],
      password: config[:password],
      timeout: 30,
    }
    sequel_opts[:encrypt] = true if driver == 'pure_tds'
    db = Sequel.connect(sequel_opts)
    db[:bench_items].limit(10).all # warm up
    sequel_ms = time_ms do
      rows = db[:bench_items].order(:id).limit(2000).all
      raise "sequel count mismatch #{rows.length}" unless rows.length == 2000
    end
    db.disconnect

    {
      'live_100x_select_1_ms' => point_ms.round(2),
      'live_10x_1k_mixed_hash_ms' => scan_1k_ms.round(2),
      'live_50k_stream_array_ms' => stream_50k_ms.round(2),
      'live_2mb_nvarchar_max_rt_ms' => lob_ms.round(2),
      'live_sequel_2k_all_ms' => sequel_ms.round(2),
    }
  end
end

PureTdsBench.run!
