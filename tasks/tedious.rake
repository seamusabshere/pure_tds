# frozen_string_literal: true

require 'rake/testtask'

namespace :test do
  namespace :tedious do
    Rake::TestTask.new(:unit) do |test_task|
      test_task.libs << 'test' << 'lib'
      test_task.test_files = FileList['test/tedious_unit_test.rb']
      test_task.warning = true
    end

    Rake::TestTask.new(:live) do |test_task|
      test_task.libs << 'test' << 'lib'
      test_task.test_files = FileList['test/tedious_live_test.rb']
      test_task.warning = true
    end
  end

  desc 'Run tedious unit wire-protocol and live RDS integration tests against pure_tds'
  task tedious: ['tedious:unit', 'tedious:live']
end
