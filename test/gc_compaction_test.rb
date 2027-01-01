# frozen_string_literal: true

require 'open3'
require 'rbconfig'
require_relative 'test_helper'

class GcCompactionTest < Minitest::Test
  def test_raises_pure_tds_error_after_gc_compaction
    skip 'GC compaction is not supported on this platform' unless GC.respond_to?(:verify_compaction_references)

    heap_keyword =
      if Gem::Version.new(RUBY_VERSION) >= Gem::Version.new('3.2')
        'expand_heap'
      else
        'double_heap'
      end

    script = <<~RUBY
      require 'pure_tds'

      GC.verify_compaction_references(#{heap_keyword}: true, toward: :empty)

      begin
        PureTds::Client.new(host: '127.0.0.1', port: 1, username: 'unused', password: 'unused', login_timeout: 1)
      rescue PureTds::Error
        exit 0
      end

      exit 1
    RUBY

    output, status = Open3.capture2e(RbConfig.ruby, '-I', File.expand_path('../lib', __dir__), '-e', script)
    assert status.success?, "expected PureTds::Error to be raised, got #{status.inspect}:\n#{output}"
  end
end
