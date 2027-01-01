# frozen_string_literal: true

require 'fileutils'
require 'json'
require 'net/http'
require 'open3'
require 'securerandom'
require 'tempfile'
require 'uri'

module PureTdsRdsTasks
  ROOT = File.expand_path('..', __dir__)
  CONFIG_PATH = File.join(ROOT, '.rds.json')
  CA_BUNDLE_PATH = File.join(ROOT, 'tmp', 'rds-global-bundle.pem')
  CA_BUNDLE_URL = 'https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem'
  CHECKIP_URL = 'https://checkip.amazonaws.com'

  REGION = ENV.fetch('PURE_TDS_AWS_REGION', 'us-east-1')
  ENGINE = 'sqlserver-ex'
  ENGINE_VERSION = '16.00.4325.4.v1'
  INSTANCE_CLASS = ENV.fetch('PURE_TDS_RDS_INSTANCE_CLASS', 'db.t3.small')
  MASTER_USERNAME = 'tdsadmin'

  module_function

  def aws_json(*args)
    command = ['aws', '--region', REGION, *args, '--output', 'json']
    stdout, stderr, status = Open3.capture3(*command)
    unless status.success?
      raise "AWS CLI failed (#{args.first(2).join(' ')}): #{stderr.strip.empty? ? stdout.strip : stderr.strip}"
    end

    stdout.strip.empty? ? {} : JSON.parse(stdout)
  end

  def aws_run(*args)
    command = ['aws', '--region', REGION, *args]
    stdout, stderr, status = Open3.capture3(*command)
    unless status.success?
      raise "AWS CLI failed (#{args.first(2).join(' ')}): #{stderr.strip.empty? ? stdout.strip : stderr.strip}"
    end

    stdout
  end

  def read_config
    File.exist?(CONFIG_PATH) ? JSON.parse(File.read(CONFIG_PATH)) : nil
  end

  def write_config(config)
    File.write(CONFIG_PATH, "#{JSON.pretty_generate(config)}\n")
    File.chmod(0o600, CONFIG_PATH)
  end

  def fetch_public_ip
    uri = URI(CHECKIP_URL)
    response = Net::HTTP.get(uri).strip
    raise "Unexpected public IP response: #{response.inspect}" unless response.match?(/\A\d{1,3}(?:\.\d{1,3}){3}\z/)

    response
  end

  def ensure_ca_bundle
    return CA_BUNDLE_PATH if File.exist?(CA_BUNDLE_PATH) && File.size(CA_BUNDLE_PATH) > 1000

    FileUtils.mkdir_p(File.dirname(CA_BUNDLE_PATH))
    uri = URI(CA_BUNDLE_URL)
    pem = Net::HTTP.get(uri)
    raise 'Downloaded RDS CA bundle looks invalid' unless pem.include?('BEGIN CERTIFICATE')

    File.write(CA_BUNDLE_PATH, pem)
    CA_BUNDLE_PATH
  end

  def describe_instance(identifier)
    result = aws_json('rds', 'describe-db-instances', '--db-instance-identifier', identifier)
    result.fetch('DBInstances', []).first
  rescue RuntimeError => error
    return nil if error.message.include?('DBInstanceNotFound')

    raise
  end

  def ensure_ingress(security_group_id, public_ip)
    cidr = "#{public_ip}/32"
    groups = aws_json('ec2', 'describe-security-groups', '--group-ids', security_group_id).fetch('SecurityGroups', [])
    group = groups.first
    return unless group

    existing_cidrs = group.fetch('IpPermissions', []).flat_map do |perm|
      next [] unless perm['FromPort'] == 1433 && perm['ToPort'] == 1433 && perm['IpProtocol'] == 'tcp'

      perm.fetch('IpRanges', []).map { |range| range['CidrIp'] }
    end
    return if existing_cidrs.include?(cidr)

    puts "Authorizing TCP 1433 from #{cidr} on #{security_group_id}..."
    aws_run(
      'ec2', 'authorize-security-group-ingress',
      '--group-id', security_group_id,
      '--protocol', 'tcp',
      '--port', '1433',
      '--cidr', cidr,
    )
  end

  def resolve_vpc_and_subnet_group
    env_vpc = ENV['PURE_TDS_VPC_ID'].to_s
    env_subnet_group = ENV['PURE_TDS_DB_SUBNET_GROUP'].to_s
    return [env_vpc, env_subnet_group] unless env_vpc.empty? || env_subnet_group.empty?

    subnet_groups = aws_json('rds', 'describe-db-subnet-groups').fetch('DBSubnetGroups', [])
    vpcs = aws_json('ec2', 'describe-vpcs').fetch('Vpcs', [])
    vpc_by_id = vpcs.to_h { |vpc| [vpc['VpcId'], vpc] }

    selected =
      subnet_groups.find { |group| vpc_by_id.dig(group['VpcId'], 'IsDefault') == true } ||
      subnet_groups.find do |group|
        tags = vpc_by_id.dig(group['VpcId'], 'Tags') || []
        tags.any? { |tag| tag['Key'] == 'Name' && tag['Value'] == 'rds-vpc' }
      end ||
      subnet_groups.first

    unless selected
      raise 'No RDS DB subnet group found; set PURE_TDS_VPC_ID and PURE_TDS_DB_SUBNET_GROUP'
    end

    [
      env_vpc.empty? ? selected.fetch('VpcId') : env_vpc,
      env_subnet_group.empty? ? selected.fetch('DBSubnetGroupName') : env_subnet_group,
    ]
  end

  def create_security_group(suffix, public_ip, vpc_id)
    group_name = "pure-tds-rds-#{suffix}"
    result = aws_json(
      'ec2', 'create-security-group',
      '--group-name', group_name,
      '--description', 'Temporary ingress for pure_tds live SQL Server tests',
      '--vpc-id', vpc_id,
    )
    security_group_id = result.fetch('GroupId')
    ensure_ingress(security_group_id, public_ip)
    security_group_id
  end

  def create_db_instance(identifier, security_group_id, password, subnet_group)
    payload = {
      DBInstanceIdentifier: identifier,
      DBInstanceClass: INSTANCE_CLASS,
      Engine: ENGINE,
      EngineVersion: ENGINE_VERSION,
      MasterUsername: MASTER_USERNAME,
      MasterUserPassword: password,
      AllocatedStorage: 20,
      StorageType: 'gp3',
      BackupRetentionPeriod: 0,
      PubliclyAccessible: true,
      DBSubnetGroupName: subnet_group,
      VpcSecurityGroupIds: [security_group_id],
      MultiAZ: false,
      AutoMinorVersionUpgrade: false,
      Tags: [
        { Key: 'Project', Value: 'pure_tds' },
        { Key: 'Purpose', Value: 'live-test-suite' },
      ],
    }

    Tempfile.create(['pure-tds-rds-', '.json']) do |tempfile|
      File.chmod(0o600, tempfile.path)
      tempfile.write(JSON.generate(payload))
      tempfile.flush
      aws_json('rds', 'create-db-instance', '--cli-input-json', "file://#{tempfile.path}")
    end
  end

  def ensure_test_databases(config)
    require File.join(ROOT, 'lib', 'pure_tds')
    client = nil
    attempts = 0
    begin
      attempts += 1
      client = PureTds::Client.new(
        host: config['host'],
        port: config['port'],
        database: 'master',
        username: config['username'],
        password: config['password'],
        encrypt: true,
        verify_certificate: true,
        ca_file: config['ca_file'],
        login_timeout: 30,
        timeout: 30,
      )
    rescue PureTds::ConnectionError, PureTds::TimeoutError => error
      raise if attempts >= 6

      puts "Waiting for SQL Server port 1433 to accept TLS login (attempt #{attempts}/6: #{error.message})..."
      sleep 10
      retry
    end

    %w[pure_tds_live_test tinytdstest].each do |database_name|
      client.execute(<<~SQL).do
        IF DB_ID('#{database_name}') IS NULL
          CREATE DATABASE [#{database_name}];
      SQL
      puts "Database ready: #{database_name}"
    end
  ensure
    client&.close
  end
end

namespace :rds do
  desc 'Provision (or reuse) the live AWS RDS SQL Server 2022 test instance and save .rds.json'
  task :up do
    public_ip = PureTdsRdsTasks.fetch_public_ip
    ca_file = PureTdsRdsTasks.ensure_ca_bundle
    config = PureTdsRdsTasks.read_config

    instance = nil
    if config && config['db_instance_identifier']
      instance = PureTdsRdsTasks.describe_instance(config['db_instance_identifier'])
    end

    if instance && %w[available creating backing-up modifying configuring-enhanced-monitoring rebooting].include?(instance['DBInstanceStatus'])
      puts "Reusing existing RDS instance #{config['db_instance_identifier']} (status: #{instance['DBInstanceStatus']})"
      PureTdsRdsTasks.ensure_ingress(config['security_group_id'], public_ip) if config['security_group_id']
    else
      suffix = SecureRandom.hex(4)
      identifier = "pure-tds-test-#{Time.now.utc.strftime('%Y%m%d')}-#{suffix}"
      password = "Aa1!#{SecureRandom.alphanumeric(20)}"
      vpc_id, subnet_group = PureTdsRdsTasks.resolve_vpc_and_subnet_group
      security_group_id = PureTdsRdsTasks.create_security_group(suffix, public_ip, vpc_id)
      config = {
        'db_instance_identifier' => identifier,
        'security_group_id' => security_group_id,
        'region' => PureTdsRdsTasks::REGION,
        'username' => PureTdsRdsTasks::MASTER_USERNAME,
        'password' => password,
        'port' => 1433,
        'ca_file' => ca_file,
        'database' => 'pure_tds_live_test',
        'tiny_tds_database' => 'tinytdstest',
      }
      PureTdsRdsTasks.write_config(config)
      puts "Creating RDS #{PureTdsRdsTasks::ENGINE} #{PureTdsRdsTasks::ENGINE_VERSION} (#{PureTdsRdsTasks::INSTANCE_CLASS}) as #{identifier}..."
      PureTdsRdsTasks.create_db_instance(identifier, security_group_id, password, subnet_group)
    end

    identifier = config['db_instance_identifier']
    puts "Waiting for #{identifier} to become available..."
    PureTdsRdsTasks.aws_run('rds', 'wait', 'db-instance-available', '--db-instance-identifier', identifier)

    instance = PureTdsRdsTasks.describe_instance(identifier)
    endpoint = instance&.fetch('Endpoint', nil)
    raise "Instance #{identifier} became available without an endpoint" unless endpoint

    config['host'] = endpoint.fetch('Address')
    config['port'] = endpoint.fetch('Port', 1433)
    config['ca_file'] = ca_file
    PureTdsRdsTasks.write_config(config)

    puts "RDS instance available: #{config['host']}:#{config['port']}"
    PureTdsRdsTasks.ensure_test_databases(config)
    puts "RDS config saved to #{PureTdsRdsTasks::CONFIG_PATH} (mode 0600)."
  end

  desc 'Show status of the live AWS RDS SQL Server test instance'
  task :status do
    config = PureTdsRdsTasks.read_config
    if config.nil? || config['db_instance_identifier'].nil?
      puts 'No .rds.json found.'
      next
    end

    instance = PureTdsRdsTasks.describe_instance(config['db_instance_identifier'])
    if instance.nil?
      puts "RDS instance #{config['db_instance_identifier']} not found in #{PureTdsRdsTasks::REGION}."
      next
    end

    endpoint = instance['Endpoint'] || {}
    puts "Identifier:     #{instance['DBInstanceIdentifier']}"
    puts "Status:         #{instance['DBInstanceStatus']}"
    puts "Engine:         #{instance['Engine']} #{instance['EngineVersion']}"
    puts "Instance class: #{instance['DBInstanceClass']}"
    puts "Endpoint:       #{endpoint['Address']}:#{endpoint['Port']}"
    puts "Security group: #{config['security_group_id']}"
  end

  desc 'Tear down the live AWS RDS SQL Server test instance and security group'
  task :down do
    config = PureTdsRdsTasks.read_config
    if config.nil?
      puts 'No .rds.json found; nothing to tear down.'
      next
    end

    identifier = config['db_instance_identifier']
    security_group_id = config['security_group_id']

    if identifier && PureTdsRdsTasks.describe_instance(identifier)
      puts "Deleting RDS instance #{identifier}..."
      PureTdsRdsTasks.aws_run(
        'rds', 'delete-db-instance',
        '--db-instance-identifier', identifier,
        '--skip-final-snapshot',
        '--delete-automated-backups',
      )
      puts "Waiting for #{identifier} deletion..."
      PureTdsRdsTasks.aws_run('rds', 'wait', 'db-instance-deleted', '--db-instance-identifier', identifier)
    end

    if security_group_id
      puts "Deleting security group #{security_group_id}..."
      begin
        PureTdsRdsTasks.aws_run('ec2', 'delete-security-group', '--group-id', security_group_id)
      rescue RuntimeError => error
        warn "Warning deleting security group #{security_group_id}: #{error.message}"
      end
    end

    FileUtils.rm_f(PureTdsRdsTasks::CONFIG_PATH)
    puts 'RDS resources removed.'
  end
end
