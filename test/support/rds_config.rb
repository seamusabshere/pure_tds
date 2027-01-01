# frozen_string_literal: true

require 'json'

module PureTds
  module TestSupport
    # Loads RDS connection settings from environment variables, falling back to
    # the gitignored .rds.json written by `rake rds:up`.
    module RdsConfig
      RDS_CONFIG_PATH = File.expand_path('../../.rds.json', __dir__)

      module_function

      def load
        file_config = read_file_config
        host = ENV['PURE_TDS_TEST_HOST'].to_s
        host = file_config['host'].to_s if host.empty?
        skip_reason = 'No RDS host configured (set PURE_TDS_TEST_HOST or run `rake rds:up`)' if host.empty?

        port_value = ENV['PURE_TDS_TEST_PORT'].to_s
        port = port_value.empty? ? (file_config['port'] || 1433).to_i : port_value.to_i

        username = ENV['PURE_TDS_TEST_USER'].to_s
        username = file_config['username'].to_s if username.empty?
        username = 'tdsadmin' if username.empty?

        password = ENV['PURE_TDS_TEST_PASSWORD'].to_s
        password = file_config['password'].to_s if password.empty?

        ca_file = ENV['PURE_TDS_TEST_CA_FILE'].to_s
        ca_file = file_config['ca_file'].to_s if ca_file.empty?
        ca_file = nil if ca_file.empty?

        {
          skip_reason: skip_reason,
          host: host,
          port: port,
          username: username,
          password: password,
          ca_file: ca_file,
          database: file_config['database'] || 'pure_tds_live_test',
          tiny_tds_database: file_config['tiny_tds_database'] || 'tinytdstest',
          db_instance_identifier: file_config['db_instance_identifier'],
          security_group_id: file_config['security_group_id'],
          region: file_config['region'] || 'us-east-1',
        }
      end

      def require_live!
        configuration = load
        abort configuration[:skip_reason] if configuration[:skip_reason]
        configuration
      end

      def read_file_config
        return {} unless File.exist?(RDS_CONFIG_PATH)

        JSON.parse(File.read(RDS_CONFIG_PATH))
      rescue JSON::ParserError
        {}
      end
    end
  end
end
