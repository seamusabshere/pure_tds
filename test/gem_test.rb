# frozen_string_literal: true

require 'fileutils'
require_relative 'test_helper'
require 'pure_tds/gem'

class GemTest < Minitest::Test
  def setup
    @original_pwd = Dir.pwd
    @gem_root = File.expand_path('..', __dir__)
  end

  def teardown
    Dir.chdir(@original_pwd)
  end

  def test_root_path_and_ports_root_path
    assert_equal @gem_root, PureTds::Gem.root_path
    assert_equal File.join(@gem_root, 'ports'), PureTds::Gem.ports_root_path

    Dir.chdir('/')
    assert_equal @gem_root, PureTds::Gem.root_path
    assert_equal File.join(@gem_root, 'ports'), PureTds::Gem.ports_root_path
  end

  def test_ports_bin_and_lib_paths_when_present_and_missing
    fake_platform = Gem::Platform.new('x86_64-unknown')
    ports_host_root = File.join(@gem_root, 'ports', 'x86_64-unknown')
    expected = %w[bin lib].map { |dir| File.join(ports_host_root, dir) }

    original_gem_platform = PureTds::Gem.method(:gem_platform)
    PureTds::Gem.singleton_class.undef_method(:gem_platform)
    PureTds::Gem.define_singleton_method(:gem_platform) { fake_platform }
    begin
      assert_empty PureTds::Gem.ports_bin_and_lib_paths

      expected.each { |path| FileUtils.mkdir_p(path) }
      assert_equal expected.sort, PureTds::Gem.ports_bin_and_lib_paths.sort

      Dir.chdir('/')
      assert_equal expected.sort, PureTds::Gem.ports_bin_and_lib_paths.sort
    ensure
      PureTds::Gem.singleton_class.undef_method(:gem_platform)
      PureTds::Gem.singleton_class.define_method(:gem_platform, original_gem_platform)
      PureTds::Gem.singleton_class.send(:private, :gem_platform)
      FileUtils.rm_rf(File.join(@gem_root, 'ports'))
    end
  end
end
