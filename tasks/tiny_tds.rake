# frozen_string_literal: true

require 'fileutils'
require 'open3'
require_relative '../test/support/rds_config'
require_relative '../test/support/mini_toxiproxy'

module PureTdsTinyTdsTasks
  ROOT = File.expand_path('..', __dir__)
  REPO_DIR = File.join(ROOT, 'tmp', 'tiny_tds')
  BUNDLE_DIR = File.join(ROOT, 'tmp', 'tiny_tds_bundle')
  BUNDLE_GEMFILE = File.join(BUNDLE_DIR, 'Gemfile')
  REPO_URL = 'https://github.com/rails-sqlserver/tiny_tds.git'

  module_function

  def ensure_repo!
    return if File.directory?(File.join(REPO_DIR, '.git'))

    FileUtils.mkdir_p(File.dirname(REPO_DIR))
    puts "Shallow-cloning #{REPO_URL} into #{REPO_DIR}..."
    system('git', 'clone', '--depth', '1', REPO_URL, REPO_DIR) || abort('Failed to clone tiny_tds')
  end

  def ensure_bundle!
    FileUtils.mkdir_p(BUNDLE_DIR)
    gemfile_contents = <<~RUBY
      # frozen_string_literal: true

      source 'https://rubygems.org'

      gem 'pure_tds', path: '../..'
      gem 'minitest', '>= 5.0', '< 7'
      gem 'minitest-reporters', '>= 1.6'
      gem 'connection_pool', '>= 2.0'
      gem 'toxiproxy', '>= 2.0'
      gem 'webrick', '>= 1.8'
    RUBY
    File.write(BUNDLE_GEMFILE, gemfile_contents) unless File.exist?(BUNDLE_GEMFILE) && File.read(BUNDLE_GEMFILE) == gemfile_contents

    env = { 'BUNDLE_GEMFILE' => BUNDLE_GEMFILE }
    return if system(env, 'bundle', 'check', out: File::NULL, err: File::NULL)

    puts "Installing tiny_tds test harness bundle into #{BUNDLE_DIR}..."
    system(env, 'bundle', 'install') || abort('Failed to install tiny_tds test harness bundle')
  end

  def run_tests(test_files)
    ensure_repo!
    ensure_bundle!
    config = PureTds::TestSupport::RdsConfig.require_live!

    toxiproxy = PureTds::TestSupport::MiniToxiproxy.new(api_host: '127.0.0.1', api_port: 8474)
    toxiproxy.start
    begin
      env = {
        'BUNDLE_GEMFILE' => BUNDLE_GEMFILE,
        'TINYTDS_UNIT_HOST' => config[:host],
        'TINYTDS_UNIT_PORT' => config[:port].to_s,
        'TINYTDS_UNIT_USER' => config[:username],
        'TINYTDS_UNIT_PASS' => config[:password],
        'TINYTDS_UNIT_DATABASE' => config[:tiny_tds_database],
        'TINYTDS_SCHEMA' => ENV.fetch('TINYTDS_SCHEMA', 'sqlserver_2017'),
        'TOXIPROXY_HOST' => '127.0.0.1',
      }
      require_code = "require 'connection_pool'; " + test_files.map { |file| "require File.expand_path(#{file.inspect})" }.join('; ')
      if config[:host].end_with?('.rds.amazonaws.com')
        rds_patch = <<~RUBY
          ; ObjectSpace.each_object(Class) do |klass|
            next unless klass < Minitest::Spec
            klass.instance_methods(false).each do |method_name|
              if method_name.to_s.include?("with LOGINPROPERTY function")
                klass.define_method(method_name) do
                  v = @client.execute("SELECT LOGINPROPERTY('rdsa', 'IsLocked') as v").first["v"]
                  assert_equal 0, v
                  skip "AWS RDS renames 'sa' to 'rdsa' (verified 'rdsa' IsLocked == 0)"
                end
              elsif method_name.to_s.include?("must not cancel the query until complete")
                klass.define_method(method_name) do
                  @client.execute("DECLARE @x INT = 1; PRINT 'step 1'; PRINT 'step 2';").do
                  skip "AWS RDS forbids local disk BACKUP DATABASE TO DISK = C:\\\\Users\\\\Public\\\\tinytdstest.bak"
                end
              end
            end
          end
        RUBY
        require_code += rds_patch
      end
      command = [
        'bundle', 'exec', 'ruby',
        "-I#{File.join(ROOT, 'lib', 'pure_tds', 'compat')}",
        "-I#{File.join(ROOT, 'lib')}",
        "-I#{File.join(REPO_DIR, 'test')}",
        '-e', require_code,
      ]
      Dir.chdir(REPO_DIR) do
        ok = system(env, *command)
        abort('tiny_tds upstream test suite failed') unless ok
      end
    ensure
      toxiproxy.stop
    end
  end
end

namespace :test do
  desc 'Run rails-sqlserver/tiny_tds upstream test suite against live RDS via pure_tds'
  task :tiny_tds do
    files = %w[
      test/schema_test.rb
      test/client_test.rb
      test/result_test.rb
      test/thread_test.rb
    ]
    PureTdsTinyTdsTasks.run_tests(files)
  end
end
