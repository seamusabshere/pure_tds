# frozen_string_literal: true

require 'rake/testtask'

Rake::TestTask.new(:test) do |test_task|
  test_task.libs << 'test' << 'lib'
  test_task.test_files = FileList['test/*_test.rb'].exclude('test/live_rds_test.rb', 'test/tedious_live_test.rb')
  test_task.warning = true
end

namespace :test do
  Rake::TestTask.new(:security) do |test_task|
    test_task.libs << 'test' << 'lib'
    test_task.test_files = FileList['test/freetds_segfault_regression_test.rb', 'test/adversarial_server_test.rb']
    test_task.warning = true
  end

  Rake::TestTask.new(:live) do |test_task|
    test_task.libs << 'test' << 'lib'
    test_task.test_files = FileList['test/live_rds_test.rb']
    test_task.warning = true
  end

  desc 'Run all offline, security, live RDS, tedious, and tiny_tds test suites'
  task all: %i[test security live tedious tiny_tds]
end

desc 'Alias for test:live'
task test_live: 'test:live'

Dir[File.expand_path('tasks/*.rake', __dir__)].sort.each { |task_file| load task_file }

task default: :test
