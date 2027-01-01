# frozen_string_literal: true

require 'fileutils'
require 'json'
require 'open3'
require_relative '../test/support/rds_config'

module PureTdsBenchTasks
  ROOT = File.expand_path('..', __dir__)
  RUNNER = File.join(ROOT, 'bench', 'benchmark_runner.rb')
  BUNDLE_DIR = File.join(ROOT, 'tmp', 'bench_bundle')
  BUNDLE_GEMFILE = File.join(BUNDLE_DIR, 'Gemfile')
  FREETDS_DIR = ENV.fetch('FREETDS_DIR', '/opt/homebrew/opt/freetds')

  module_function

  def ensure_bench_bundle!
    FileUtils.mkdir_p(BUNDLE_DIR)
    gemfile_contents = <<~RUBY
      # frozen_string_literal: true

      source 'https://rubygems.org'

      gem 'tiny_tds', '~> 3.4'
      gem 'sequel', '~> 5.0'
      gem 'bigdecimal', '>= 2.0', '< 5'
    RUBY
    File.write(BUNDLE_GEMFILE, gemfile_contents) unless File.exist?(BUNDLE_GEMFILE) && File.read(BUNDLE_GEMFILE) == gemfile_contents

    env = {
      'BUNDLE_GEMFILE' => BUNDLE_GEMFILE,
      'BUNDLE_BUILD__TINY_TDS' => "--enable-system-freetds --with-freetds-dir=#{FREETDS_DIR}",
    }
    return if system(env, 'bundle', 'check', out: File::NULL, err: File::NULL)

    puts "Installing isolated C tiny_tds benchmark bundle into #{BUNDLE_DIR}..."
    system(env, 'bundle', 'install') || abort("Failed to install tiny_tds benchmark bundle (check FreeTDS at #{FREETDS_DIR})")
  end

  def run_one(label, env, cmd)
    print "Running #{label}... "
    stdout, stderr, status = Open3.capture3(env, *cmd)
    unless status.success?
      puts 'FAILED'
      warn stdout unless stdout.empty?
      warn stderr unless stderr.empty?
      abort("Benchmark #{label} failed")
    end
    json_line = stdout.lines.find { |line| line.start_with?('BENCH_JSON:') }
    abort("Benchmark #{label} did not emit BENCH_JSON output:\n#{stdout}\n#{stderr}") unless json_line

    puts 'done'
    JSON.parse(json_line.sub('BENCH_JSON:', '').strip)
  end

  def print_comparison_table(title, c_results, ruby_results, yjit_results)
    puts "\n=== #{title} ==="
    format_str = '%-30s %14s %14s %14s %12s'
    puts format(format_str, 'Workload', 'tiny_tds (C)', 'pure_tds', 'pure+YJIT', 'YJIT/C')
    puts '-' * 90
    c_results.each_key do |metric|
      c_val = c_results[metric]
      r_val = ruby_results[metric]
      y_val = yjit_results[metric]
      ratio = format('%.2fx', y_val / c_val)
      puts format(
        format_str,
        metric,
        format('%.1f ms', c_val),
        format('%.1f ms', r_val),
        format('%.1f ms', y_val),
        ratio,
      )
    end
    puts ''
  end

  def with_local_wire_server
    server_script = File.join(ROOT, 'bench', 'local_wire_server.rb')
    reader, writer = IO.pipe
    pid = Process.spawn('ruby', server_script, out: writer)
    writer.close
    ready_line = reader.gets&.strip
    abort('Failed to start local TDS wire server') unless ready_line&.start_with?('READY:')

    port = ready_line.sub('READY:', '')
    yield port
  ensure
    begin
      Process.kill('TERM', pid) if pid
      Process.wait(pid) if pid
    rescue Errno::ESRCH, Errno::ECHILD
      nil
    end
    reader&.close unless reader.nil? || reader.closed?
  end

  def run_mode(mode)
    ensure_bench_bundle!
    PureTds::TestSupport::RdsConfig.require_live! if mode == 'live'

    c_env = { 'BUNDLE_GEMFILE' => BUNDLE_GEMFILE }
    ruby_env = { 'BUNDLE_GEMFILE' => File.join(ROOT, 'Gemfile') }

    if mode == 'local'
      with_local_wire_server do |port|
        c_env['BENCH_LOCAL_PORT'] = port
        ruby_env['BENCH_LOCAL_PORT'] = port
        c_results = run_one("tiny_tds (C) [#{mode}]", c_env, ['bundle', 'exec', 'ruby', RUNNER, 'tiny_tds', mode])
        ruby_results = run_one("pure_tds (no YJIT) [#{mode}]", ruby_env, ['bundle', 'exec', 'ruby', RUNNER, 'pure_tds', mode])
        yjit_results = run_one("pure_tds (--yjit) [#{mode}]", ruby_env, ['bundle', 'exec', 'ruby', '--yjit', RUNNER, 'pure_tds', mode])
        print_comparison_table("Benchmark Comparison: #{mode.upcase} (lower is faster)", c_results, ruby_results, yjit_results)
      end
    else
      c_results = run_one("tiny_tds (C) [#{mode}]", c_env, ['bundle', 'exec', 'ruby', RUNNER, 'tiny_tds', mode])
      ruby_results = run_one("pure_tds (no YJIT) [#{mode}]", ruby_env, ['bundle', 'exec', 'ruby', RUNNER, 'pure_tds', mode])
      yjit_results = run_one("pure_tds (--yjit) [#{mode}]", ruby_env, ['bundle', 'exec', 'ruby', '--yjit', RUNNER, 'pure_tds', mode])
      print_comparison_table("Benchmark Comparison: #{mode.upcase} (lower is faster)", c_results, ruby_results, yjit_results)
    end
  end
end

namespace :bench do
  desc 'Benchmark tiny_tds (C/FreeTDS) vs pure_tds (no YJIT & --yjit) on local loopback TDS wire stream'
  task :local do
    PureTdsBenchTasks.run_mode('local')
  end

  desc 'Benchmark tiny_tds (C/FreeTDS) vs pure_tds (no YJIT & --yjit) against live AWS RDS SQL Server'
  task :live do
    PureTdsBenchTasks.run_mode('live')
  end
end

desc 'Run both local wire and live RDS benchmarks comparing tiny_tds vs pure_tds'
task bench: ['bench:local', 'bench:live']
