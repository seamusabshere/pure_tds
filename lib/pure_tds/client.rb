# frozen_string_literal: true

require 'openssl'
require_relative 'error'
require_relative 'packet_io'
require_relative 'prelogin'
require_relative 'login7'
require_relative 'token_stream'
require_relative 'result'

module PureTds
  # Pure-Ruby MS-TDS 7.3/7.4/8.0 client exposing a TinyTds-compatible API.
  class Client
    ALL_HEADERS_TRANSACTION_DESCRIPTOR_TYPE = 2
    EMPTY_TRANSACTION_DESCRIPTOR = ("\x00" * 8).b.freeze
    MAX_ROUTING_REDIRECTS = 2

    TDS_VERSION_CODES = {
      '73' => { wire: Login7::TDS_VERSION_73, code: 11, name: 'DBTDS_7_3', description: 'Microsoft SQL Server 2008' },
      '7.3' => { wire: Login7::TDS_VERSION_73, code: 11, name: 'DBTDS_7_3', description: 'Microsoft SQL Server 2008' },
      '74' => { wire: Login7::TDS_VERSION_74, code: 12, name: 'DBTDS_7_4', description: 'Microsoft SQL Server 2012/2014' },
      '7.4' => { wire: Login7::TDS_VERSION_74, code: 12, name: 'DBTDS_7_4', description: 'Microsoft SQL Server 2012/2014' },
      '80' => { wire: Login7::TDS_VERSION_80, code: 13, name: 'DBTDS_8_0', description: 'Microsoft SQL Server 2022+' },
      '8.0' => { wire: Login7::TDS_VERSION_80, code: 13, name: 'DBTDS_8_0', description: 'Microsoft SQL Server 2022+' },
    }.freeze

    UNSUPPORTED_OLD_TDS_VERSIONS = %w[42 4.2 46 4.6 70 7.0 71 7.1 72 7.2 90 9.0].freeze
    ALLOWED_ENCRYPT_OPTIONS = [true, false, :optional, :required, :strict].freeze
    TDS_VERSION_73A = 0x730A_0003
    LOGIN_ALLOWED_TOKENS = %i[loginack envchange featureextack info error sspi done].freeze
    GENERIC_LOGIN_FAILED_ERROR_NUMBER = 18_456

    @default_tds_version = '7.4'
    @default_query_options = {
      as: :hash,
      symbolize_keys: false,
      cache_rows: true,
      timezone: :local,
      empty_sets: true,
    }

    attr_reader :query_options, :message_handler, :encoding, :charset,
                :return_code, :timeout, :tds_version, :server_version

    class << self
      attr_reader :default_query_options
      attr_accessor :default_tds_version

      def transpose_iconv_encoding(encoding)
        encoding
      end

      def local_offset
        ::Time.local(2010).utc_offset.to_r / 86_400
      end
    end

    def initialize(opts = {})
      host, port, bare_dataserver = parse_host_and_port(opts)
      if opts[:username].nil? && opts[:access_token].nil?
        raise ArgumentError, 'missing :username option'
      end

      @host = host
      @port = port
      @bare_dataserver = bare_dataserver
      @database = opts[:database].to_s
      @username = parse_username(opts)
      @password = opts[:password].to_s
      @access_token = opts[:access_token]
      @appname = opts[:appname] || 'PureTds'
      @azure = !!opts[:azure]
      @read_only_intent = !!opts[:read_only_intent]
      @login_timeout = (opts[:login_timeout] || 60).to_i
      @timeout = (opts[:timeout] || 5).to_i
      @encrypt_option = opts.key?(:encrypt) ? opts[:encrypt] : true
      unless ALLOWED_ENCRYPT_OPTIONS.include?(@encrypt_option)
        raise ArgumentError, "invalid :encrypt option #{@encrypt_option.inspect} (expected #{ALLOWED_ENCRYPT_OPTIONS.inspect})"
      end
      @ca_file = opts[:ca_file]
      @verify_certificate = opts.key?(:verify_certificate) ? !!opts[:verify_certificate] : nil
      @trust_server_certificate = opts.key?(:trust_server_certificate) ? !!opts[:trust_server_certificate] : nil

      version_spec = resolve_tds_version(opts)
      @strict_tls = (@encrypt_option == :strict || version_spec[:code] == 13)
      @requested_tds_version = version_spec[:wire]
      @tds_version = version_spec[:code]
      @tds_version_spec = version_spec
      @packet_size = (opts[:packet_size] || PacketIo::DEFAULT_PACKET_SIZE).to_i
      unless (512..32_767).cover?(@packet_size)
        raise ArgumentError, "invalid :packet_size #{@packet_size.inspect} (expected 512..32767)"
      end

      @message_handler = opts[:message_handler]
      if @message_handler && !@message_handler.respond_to?(:call)
        raise ArgumentError, ':message_handler must implement `call` (eg, a Proc or a Method)'
      end

      encoding_name =
        if opts[:encoding].nil? || opts[:encoding].to_s.casecmp('utf8').zero?
          'UTF-8'
        else
          opts[:encoding].to_s.upcase
        end
      @charset = encoding_name
      transposed = self.class.transpose_iconv_encoding(@charset)
      @encoding = Encoding.find(transposed)
      @query_options = self.class.default_query_options.dup

      @transaction_descriptor = EMPTY_TRANSACTION_DESCRIPTOR
      @return_code = nil
      @sqlsent = false
      @canceled = false
      @closed = false
      @dead = false
      @server_version = nil
      @packet_io = nil
      @token_stream = nil
      @active_result = nil

      connect_with_routing
    end

    def execute(sql)
      converted_sql = String.try_convert(sql)
      raise TypeError, 'no implicit conversion of nil into String' if sql.nil?
      raise TypeError, "no implicit conversion of #{sql.class} into String" if converted_sql.nil?

      if closed?
        error = ConnectionError.new('closed connection')
        error.source = 'error'
        error.db_error_number = 20047
        error.severity = 9
        raise error
      end
      if dead?
        error = ConnectionError.new('DBPROCESS is dead or not enabled')
        error.source = 'error'
        error.db_error_number = 20047
        error.severity = 9
        raise error
      end
      if sqlsent? && !@active_result&.send(:try_finish_trailing_tokens!)
        error = Error.new('Attempt to initiate a new Adaptive Server operation with results pending')
        error.source = 'error'
        error.db_error_number = 20019
        error.severity = 7
        raise error
      end

      @return_code = nil
      @canceled = false

      if converted_sql.empty?
        empty_result = Result.new(self, @token_stream, @query_options.dup)
        empty_result.send(:finish_stream!)
        return empty_result
      end

      payload = build_sql_batch_payload(converted_sql)
      @packet_io.reset_stream
      @packet_io.begin_deadline(@timeout)
      begin
        @packet_io.send_message(PacketIo::PACKET_SQL_BATCH, payload)
      rescue TimeoutError, ConnectionError, ProtocolError
        mark_dead!
        raise
      ensure
        @packet_io.clear_deadline
      end

      @sqlsent = true
      @active_result = Result.new(self, @token_stream, @query_options.dup)
    end

    def escape(string)
      converted = String.try_convert(string)
      raise TypeError, "wrong argument type #{string.class} (expected String)" if converted.nil?

      converted.gsub("'", "''").force_encoding(@encoding)
    end

    def identity_sql
      'SELECT CAST(SCOPE_IDENTITY() AS bigint) AS [Ident]'
    end

    def close
      return true if @closed

      @closed = true
      @dead = true
      @sqlsent = false
      @active_result = nil
      @packet_io&.close
      true
    end

    def closed?
      @closed
    end

    def dead?
      @dead || @packet_io.nil? || @packet_io.closed?
    end

    def active?
      !closed? && !dead?
    end

    def sqlsent?
      @sqlsent
    end

    def canceled?
      @canceled
    end

    def tds_73?
      @tds_version >= 11
    end

    def tds_version_info
      spec = TDS_VERSION_CODES.values.find { |entry| entry[:code] == @tds_version }
      "#{spec[:name]} - #{spec[:description]}" if spec
    end

    private

    def resolve_tds_version(opts)
      raw = opts[:tds_version] || ENV['TDSVER'] || self.class.default_tds_version || '7.4'
      key = raw.to_s
      if UNSUPPORTED_OLD_TDS_VERSIONS.include?(key)
        error = Error.new('connecting with a TDS version older than 7.3!')
        error.source = 'error'
        raise error
      end

      TDS_VERSION_CODES.fetch(key) do
        error = Error.new("unsupported TDS version #{key.inspect}")
        error.source = 'error'
        raise error
      end
    end

    def connect_with_routing
      current_host = @host
      current_port = @port
      redirects = 0

      loop do
        @packet_io = PacketIo.new(
          host: current_host,
          port: current_port,
          login_timeout: @login_timeout,
          timeout: @timeout,
          bare_dataserver: @bare_dataserver && redirects.zero?,
        )
        @packet_io.packet_size = @packet_size
        @packet_io.connect
        @token_stream = TokenStream.new(@packet_io)

        routing = handshake_and_login(current_host)
        break if routing.nil?

        @packet_io.close
        redirects += 1
        if redirects > MAX_ROUTING_REDIRECTS
          raise ProtocolError, "Exceeded maximum TDS routing redirects (#{MAX_ROUTING_REDIRECTS})"
        end

        current_host = routing[:host]
        current_port = routing[:port]
      end
    rescue StandardError
      @packet_io&.close
      @dead = true
      raise
    end

    def handshake_and_login(target_host)
      ssl_context = build_ssl_context
      if @strict_tls
        @packet_io.start_strict_tls(ssl_context)
      end

      requested_encryption =
        if @strict_tls
          Prelogin::ENCRYPT_NOT_SUP
        else
          case @encrypt_option
          when false then Prelogin::ENCRYPT_NOT_SUP
          when :optional then Prelogin::ENCRYPT_OFF
          when :required then Prelogin::ENCRYPT_REQ
          when true then Prelogin::ENCRYPT_ON
          else
            raise ArgumentError, "invalid :encrypt option #{@encrypt_option.inspect}"
          end
        end

      prelogin_bytes = Prelogin.build(encryption: requested_encryption)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + @login_timeout
      @packet_io.send_message(PacketIo::PACKET_PRELOGIN, prelogin_bytes, deadline: deadline)
      packet_type, response_payload = @packet_io.read_raw_message(deadline)
      unless packet_type == PacketIo::PACKET_TABULAR_RESULT
        raise ProtocolError, "Expected TABULAR_RESULT (0x04) for PRELOGIN response, got 0x#{packet_type.to_s(16)}"
      end

      server_prelogin = Prelogin.parse(response_payload)
      server_encryption = server_prelogin[:encryption]

      if @strict_tls
        unless server_encryption.nil? || Prelogin::ALLOWED_ENCRYPTION_VALUES.include?(server_encryption)
          raise ProtocolError, "Unknown PRELOGIN encryption flag 0x#{server_encryption.inspect}"
        end
      else
        case @encrypt_option
        when false
          case server_encryption
          when Prelogin::ENCRYPT_NOT_SUP, Prelogin::ENCRYPT_OFF
            keep_tls_after_login = false
          when Prelogin::ENCRYPT_ON, Prelogin::ENCRYPT_REQ
            raise ConnectionError, 'Server requires encryption, set :encrypt to true'
          else
            raise ProtocolError,
                  "Unsupported PRELOGIN encryption flag #{server_encryption.inspect} for encrypt: false"
          end
        when :optional
          case server_encryption
          when Prelogin::ENCRYPT_ON, Prelogin::ENCRYPT_REQ
            @packet_io.perform_prelogin_tls_handshake(ssl_context)
            keep_tls_after_login = true
          when Prelogin::ENCRYPT_OFF
            @packet_io.perform_prelogin_tls_handshake(ssl_context)
            keep_tls_after_login = false
          when Prelogin::ENCRYPT_NOT_SUP
            keep_tls_after_login = false
          else
            raise ProtocolError, "Unknown PRELOGIN encryption flag 0x#{server_encryption.inspect}"
          end
        when true, :required
          case server_encryption
          when Prelogin::ENCRYPT_ON, Prelogin::ENCRYPT_REQ
            @packet_io.perform_prelogin_tls_handshake(ssl_context)
            keep_tls_after_login = true
          else
            raise ConnectionError, 'Server did not negotiate encryption, but :encrypt is set to true'
          end
        else
          raise ArgumentError, "invalid :encrypt option #{@encrypt_option.inspect}"
        end
      end

      login7_bytes = Login7.build(
        host: target_host,
        username: @username,
        password: @password,
        database: @database,
        appname: @appname,
        packet_size: @packet_size,
        tds_version: @requested_tds_version,
        read_only_intent: @read_only_intent,
        access_token: @access_token,
      )

      @packet_io.reset_stream
      @packet_io.begin_deadline(@login_timeout)
      begin
        @packet_io.send_message(PacketIo::PACKET_LOGIN7, login7_bytes)
        if !@strict_tls && !keep_tls_after_login && @packet_io.prelogin_tls_active?
          @packet_io.disable_prelogin_tls
        end
        read_login_response
      ensure
        @packet_io.clear_deadline
      end
    end

    def read_login_response
      routing = nil
      login_error = nil
      saw_loginack = false

      loop do
        token = @token_stream.read_token
        token_type = token[0]
        unless LOGIN_ALLOWED_TOKENS.include?(token_type)
          raise ProtocolError, "Unexpected token #{token_type.inspect} in LOGIN7 response"
        end

        case token_type
        when :loginack
          saw_loginack = true
          program_version = token[1][:program_version]
          if program_version.is_a?(Array) && program_version.length == 4
            @server_version =
              (program_version[0] * 1_000_000) +
              (program_version[1] * 10_000) +
              ((program_version[2] << 8) | program_version[3])
          end
          update_tds_version_from_wire(token[1][:tds_version])
        when :envchange
          envchange = token[1]
          if envchange[:env_type] == TokenStream::ENVCHANGE_ROUTING
            routing = { host: envchange[:host], port: envchange[:port] }
          else
            apply_envchange(envchange)
          end
        when :featureextack, :sspi
          # Allowed during LOGIN7 negotiation.
        when :info
          # Suppress info messages during login to match TinyTds behavior.
        when :error
          info = token[1]
          next if info[:severity].to_i <= 10

          error = build_message_error(info)
          if login_error.nil? ||
               login_error.db_error_number == GENERIC_LOGIN_FAILED_ERROR_NUMBER ||
               (error.db_error_number != GENERIC_LOGIN_FAILED_ERROR_NUMBER &&
                 error.severity.to_i >= login_error.severity.to_i)
            login_error = error
          end
        when :done
          break unless token[1][:more?]
        end
      end

      raise login_error if login_error
      if routing.nil? && !saw_loginack
        raise ProtocolError, 'LOGIN7 response completed without LOGINACK token'
      end

      routing
    end

    def update_tds_version_from_wire(wire_version)
      case wire_version
      when Login7::TDS_VERSION_73, TDS_VERSION_73A
        @tds_version = 11
      when Login7::TDS_VERSION_74
        @tds_version = 12
      when Login7::TDS_VERSION_80
        @tds_version = 13
      else
        raise ProtocolError, "Unsupported negotiated TDS version 0x#{wire_version.to_i.to_s(16)}"
      end
    end

    # [MS-TDS] 2.2.5.3 ALL_HEADERS prefix carrying the 8-byte transaction descriptor.
    def build_sql_batch_payload(sql)
      all_headers = [
        22, # TotalLength
        18, # HeaderLength
        ALL_HEADERS_TRANSACTION_DESCRIPTOR_TYPE,
      ].pack('VVv') + @transaction_descriptor + [1].pack('V') # OutstandingRequestCount = 1

      all_headers + sql.encode(Encoding::UTF_16LE).b
    end

    def build_ssl_context
      ssl_context = OpenSSL::SSL::SSLContext.new
      ssl_context.min_version = OpenSSL::SSL::TLS1_2_VERSION
      # SQL Server only allows TLS 1.3 on TDS 8.0 strict connections; TLS 1.3
      # post-handshake tickets break TDS 7.4 PRELOGIN-framed handshakes.
      if @strict_tls
        ssl_context.alpn_protocols = ['tds/8.0'] if ssl_context.respond_to?(:alpn_protocols=)
      else
        ssl_context.max_version = OpenSSL::SSL::TLS1_2_VERSION
      end

      should_verify =
        if !@verify_certificate.nil?
          @verify_certificate
        elsif !@ca_file.nil?
          true
        elsif !@trust_server_certificate.nil?
          !@trust_server_certificate
        elsif @azure
          true
        else
          false
        end

      if should_verify
        ssl_context.verify_mode = OpenSSL::SSL::VERIFY_PEER
        ssl_context.verify_hostname = true
        if @ca_file
          ssl_context.ca_file = @ca_file
        else
          cert_store = OpenSSL::X509::Store.new
          cert_store.set_default_paths
          ssl_context.cert_store = cert_store
        end
      else
        ssl_context.verify_mode = OpenSSL::SSL::VERIFY_NONE
      end

      ssl_context
    end

    def parse_host_and_port(opts)
      dataserver = opts[:dataserver].to_s
      if !dataserver.empty?
        if dataserver.include?(':')
          host, _, port = dataserver.rpartition(':')
          [host, port.to_i, false]
        else
          [dataserver, (opts[:port] || 1433).to_i, true]
        end
      elsif opts[:host] && !opts[:host].to_s.empty?
        [opts[:host].to_s, (opts[:port] || 1433).to_i, false]
      else
        raise ArgumentError, 'missing :host option if no :dataserver given'
      end
    end

    def parse_username(opts)
      host = opts[:host]
      username = opts[:username]
      return '' if username.nil?
      return username.to_s if !opts[:azure]
      return username.to_s if username.include?('@') && !username.include?('database.windows.net')

      user, domain = username.split('@')
      domain ||= host.to_s
      "#{user}@#{domain.split('.').first}"
    end

    def apply_envchange(envchange)
      case envchange[:env_type]
      when TokenStream::ENVCHANGE_PACKET_SIZE
        raw_size = envchange[:new_value].to_s
        unless raw_size.match?(/\A\d+\z/)
          raise ProtocolError, "Server sent an invalid packet size: #{raw_size.inspect}"
        end
        new_size = raw_size.to_i
        unless (512..32_767).cover?(new_size)
          raise ProtocolError, "Server sent an invalid packet size: #{raw_size.inspect}"
        end
        @packet_io.packet_size = new_size
      when TokenStream::ENVCHANGE_BEGIN_TRAN, TokenStream::ENVCHANGE_ENLIST_DTC
        descriptor = envchange[:new_value]
        @transaction_descriptor = descriptor if descriptor && descriptor.bytesize == 8
      when TokenStream::ENVCHANGE_COMMIT_TRAN, TokenStream::ENVCHANGE_ROLLBACK_TRAN,
           TokenStream::ENVCHANGE_DEFECT_TRAN
        @transaction_descriptor = EMPTY_TRANSACTION_DESCRIPTOR
      when TokenStream::ENVCHANGE_RESET_CONNECTION
        @transaction_descriptor = EMPTY_TRANSACTION_DESCRIPTOR
      end
    end

    def update_return_code(code)
      @return_code = code
    end

    def clear_sqlsent!
      @sqlsent = false
      @active_result = nil
    end

    def mark_canceled!
      @canceled = true
    end

    def mark_dead!
      @dead = true
      @sqlsent = false
      @active_result = nil
      @packet_io&.close
    end

    def build_message_error(info)
      error = Error.new(info[:message])
      error.source = 'message'
      error.db_error_number = info[:number]
      error.severity = info[:severity]
      error.os_error_number = info[:state]
      error.state = info[:state]
      error.server_name = info[:server_name]
      error.proc_name = info[:proc_name]
      error.line_number = info[:line_number]
      error
    end

    def dispatch_message_handler(info)
      return unless @message_handler

      @message_handler.call(build_message_error(info))
    end
  end
end
