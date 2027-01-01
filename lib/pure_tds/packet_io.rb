# frozen_string_literal: true

require 'openssl'
require 'rbconfig'
require 'socket'

module PureTds
  # Manages raw TCP framing, 8-byte [MS-TDS] packet headers, deadlines,
  # TDS 7.4 TLS-wrapped-in-PRELOGIN (0x12) handshakes, and TDS 8.0 strict TLS.
  class PacketIo
    HEADER_SIZE = 8
    DEFAULT_PACKET_SIZE = 4096

    STATUS_NORMAL = 0x00
    STATUS_EOM = 0x01
    STATUS_IGNORE = 0x02

    PACKET_SQL_BATCH = 0x01
    PACKET_TABULAR_RESULT = 0x04
    PACKET_ATTENTION = 0x06
    PACKET_LOGIN7 = 0x10
    PACKET_PRELOGIN = 0x12

    attr_accessor :packet_size, :timeout

    def initialize(host:, port:, login_timeout: 60, timeout: 5, bare_dataserver: false)
      @host = host
      @port = port
      @login_timeout = login_timeout
      @timeout = timeout
      @bare_dataserver = bare_dataserver
      @packet_size = DEFAULT_PACKET_SIZE
      @tcp_socket = nil
      @ssl_socket = nil
      @bridge_socket = nil
      @strict_tls = false
      @closed = false
      @next_packet_id = 1
      @incoming_buffer = String.new(encoding: Encoding::BINARY)
      @incoming_offset = 0
      @incoming_eom = false
      @incoming_packet_type = nil
      @active_deadline = nil
      @pending_bridge_writes = String.new(encoding: Encoding::BINARY)
    end

    def connect
      @tcp_socket = connect_tcp_socket
      @tcp_socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
      @closed = false
      self
    rescue Errno::ETIMEDOUT
      raise timeout_error('Adaptive Server connection timed out')
    rescue SocketError => error
      if @bare_dataserver && !RbConfig::CONFIG['host_os'].match?(/darwin/i)
        raise connection_error(
          "Server name not found in configuration files (#{@host}): #{error.message}",
          db_error_number: 20012,
          severity: 2,
        )
      end
      raise connection_error(
        "Adaptive Server is unavailable or does not exist (#{@host}:#{@port}): #{error.message}",
        db_error_number: 20009,
        severity: 9,
      )
    rescue SystemCallError => error
      raise connection_error(
        "Adaptive Server is unavailable or does not exist (#{@host}:#{@port}): #{error.message}",
        db_error_number: 20009,
        severity: 9,
      )
    end

    def closed?
      @closed || @tcp_socket.nil? || @tcp_socket.closed?
    end

    def close
      @closed = true
      safe_close(@ssl_socket)
      safe_close(@bridge_socket)
      safe_close(@tcp_socket)
      @ssl_socket = nil
      @bridge_socket = nil
      @tcp_socket = nil
      @pending_bridge_writes.clear
    end

    def start_strict_tls(ssl_context)
      deadline = monotonic_deadline(@login_timeout)
      ssl_socket = OpenSSL::SSL::SSLSocket.new(@tcp_socket, ssl_context)
      ssl_socket.hostname = @host
      ssl_socket.sync_close = true
      loop do
        result = ssl_socket.connect_nonblock(exception: false)
        case result
        when :wait_readable
          wait_readable(@tcp_socket, deadline, 'Adaptive Server connection timed out')
        when :wait_writable
          wait_writable(@tcp_socket, deadline, 'Adaptive Server connection timed out')
        else
          break
        end
      end
      @ssl_socket = ssl_socket
      @strict_tls = true
      @tcp_socket = ssl_socket
    rescue OpenSSL::SSL::SSLError => error
      raise connection_error("TLS handshake failed: #{error.message}")
    end

    # TDS 7.4 wraps the TLS ClientHello/ServerHello handshake records inside
    # PRELOGIN (0x12) packets. Pairing OpenSSL::SSL::SSLSocket over a local
    # UNIXSocket.pair lets us pump those bytes cleanly without background threads.
    def perform_prelogin_tls_handshake(ssl_context)
      deadline = monotonic_deadline(@login_timeout)
      ssl_side, bridge_side = UNIXSocket.pair
      [ssl_side, bridge_side].each do |sock|
        begin
          sock.setsockopt(Socket::SOL_SOCKET, Socket::SO_SNDBUF, 65_536)
          sock.setsockopt(Socket::SOL_SOCKET, Socket::SO_RCVBUF, 65_536)
        rescue SystemCallError
          nil
        end
      end
      ssl_socket = OpenSSL::SSL::SSLSocket.new(ssl_side, ssl_context)
      ssl_socket.hostname = @host
      ssl_socket.sync_close = true

      @ssl_socket = ssl_socket
      @bridge_socket = bridge_side
      @pending_bridge_writes.clear

      loop do
        flush_pending_to_bridge
        result = ssl_socket.connect_nonblock(exception: false)
        drain_bridge_as_prelogin_packets(deadline)

        case result
        when :wait_readable
          next if flush_pending_to_bridge

          packet_type, payload = read_raw_message(deadline)
          unless packet_type == PACKET_PRELOGIN
            raise ProtocolError,
                  "Expected PRELOGIN (0x12) during TLS handshake, got 0x#{packet_type.to_s(16)}"
          end
          @pending_bridge_writes << payload
          flush_pending_to_bridge
        when :wait_writable
          next if flush_pending_to_bridge

          wait_writable(ssl_side, deadline, 'Adaptive Server connection timed out')
        else
          break
        end
      end

      @strict_tls = false
      true
    rescue OpenSSL::SSL::SSLError => error
      raise connection_error("TLS handshake failed: #{error.message}")
    end

    def disable_prelogin_tls
      return unless @ssl_socket && !@strict_tls

      safe_close(@ssl_socket)
      safe_close(@bridge_socket)
      @ssl_socket = nil
      @bridge_socket = nil
      @pending_bridge_writes.clear
    end

    def prelogin_tls_active?
      !@ssl_socket.nil? && !@strict_tls
    end

    def begin_deadline(seconds = @timeout)
      @active_deadline = seconds && seconds > 0 ? monotonic_deadline(seconds) : nil
    end

    def clear_deadline
      @active_deadline = nil
    end

    def current_deadline
      @active_deadline || (@timeout && @timeout > 0 ? monotonic_deadline(@timeout) : nil)
    end

    def send_message(packet_type, payload, deadline: current_deadline)
      ensure_open!
      max_payload = [@packet_size - HEADER_SIZE, 1].max
      data = payload.b
      offset = 0
      remaining = data.bytesize

      if remaining.zero?
        packet = build_header(packet_type, STATUS_EOM, HEADER_SIZE)
        write_transport(packet, deadline)
        return
      end

      # SQL Server expects each TDS packet to be framed as its own TLS record;
      # concatenating multiple TDS packets into one SSL_write causes RDS SQL Server
      # 2022 to reset the connection.
      while remaining > 0
        chunk_size = remaining > max_payload ? max_payload : remaining
        remaining -= chunk_size
        status = remaining.zero? ? STATUS_EOM : STATUS_NORMAL
        packet = build_header(packet_type, status, HEADER_SIZE + chunk_size)
        packet << data.byteslice(offset, chunk_size)
        offset += chunk_size
        write_transport(packet, deadline)
      end
    end

    # Reads a complete TDS message (used for PRELOGIN and TLS handshake framing).
    def read_raw_message(deadline = current_deadline)
      ensure_open!
      combined = String.new(encoding: Encoding::BINARY)
      packet_type = nil

      loop do
        header = read_exact_raw(@tcp_socket, HEADER_SIZE, deadline)
        packet_type, status, total_length, _spid, _packet_id, _window = header.unpack('CCnnCC')
        if total_length < HEADER_SIZE
          raise ProtocolError, "Invalid TDS packet length #{total_length} (< #{HEADER_SIZE})"
        end

        payload_length = total_length - HEADER_SIZE
        if payload_length > 0
          combined << read_exact_raw(@tcp_socket, payload_length, deadline)
        end
        break if (status & STATUS_EOM) != 0
      end

      [packet_type, combined]
    end

    # Resets streaming packet state before reading a new server response message.
    def reset_stream
      @incoming_buffer.clear
      @incoming_offset = 0
      @incoming_eom = false
      @incoming_packet_type = nil
    end

    def stream_eom?
      @incoming_eom && @incoming_offset >= @incoming_buffer.bytesize
    end

    def read_byte
      ensure_available(1)
      byte = @incoming_buffer.getbyte(@incoming_offset)
      @incoming_offset += 1
      byte
    end

    # Reads exactly `length` bytes from the streaming TDS tabular response.
    # For large fields, reads in bounded chunks to avoid pre-allocating huge
    # buffers if a rogue server advertises an oversized length and closes early.
    def read_bytes(length)
      return String.new(encoding: Encoding::BINARY) if length == 0
      raise ProtocolError, "Negative read length #{length}" if length < 0

      if length <= 65_536
        ensure_available(length)
        slice = @incoming_buffer.byteslice(@incoming_offset, length)
        @incoming_offset += length
        return slice
      end

      result = String.new(encoding: Encoding::BINARY)
      remaining = length
      while remaining > 0
        chunk_target = remaining > 65_536 ? 65_536 : remaining
        available = @incoming_buffer.bytesize - @incoming_offset
        if available.zero?
          read_next_stream_packet
          available = @incoming_buffer.bytesize - @incoming_offset
          next if available.zero?
        end
        take = available < chunk_target ? available : chunk_target
        result << @incoming_buffer.byteslice(@incoming_offset, take)
        @incoming_offset += take
        remaining -= take
      end
      result
    end

    def read_uint16_le
      ensure_available(2)
      value = @incoming_buffer.unpack1('v', offset: @incoming_offset)
      @incoming_offset += 2
      value
    end

    def read_int16_le
      ensure_available(2)
      value = @incoming_buffer.unpack1('s<', offset: @incoming_offset)
      @incoming_offset += 2
      value
    end

    def read_uint32_le
      ensure_available(4)
      value = @incoming_buffer.unpack1('V', offset: @incoming_offset)
      @incoming_offset += 4
      value
    end

    def read_int32_le
      ensure_available(4)
      value = @incoming_buffer.unpack1('l<', offset: @incoming_offset)
      @incoming_offset += 4
      value
    end

    def read_uint64_le
      ensure_available(8)
      value = @incoming_buffer.unpack1('Q<', offset: @incoming_offset)
      @incoming_offset += 8
      value
    end

    def read_int64_le
      ensure_available(8)
      value = @incoming_buffer.unpack1('q<', offset: @incoming_offset)
      @incoming_offset += 8
      value
    end

    def read_float32_le
      ensure_available(4)
      value = @incoming_buffer.unpack1('e', offset: @incoming_offset)
      @incoming_offset += 4
      value
    end

    def read_float64_le
      ensure_available(8)
      value = @incoming_buffer.unpack1('E', offset: @incoming_offset)
      @incoming_offset += 8
      value
    end

    def read_b_varchar
      char_count = read_byte
      return ''.encode(Encoding::UTF_8) if char_count.zero?

      raw = read_bytes(char_count * 2).force_encoding(Encoding::UTF_16LE)
      raise ProtocolError, 'Invalid UTF-16LE sequence in TDS token' unless raw.valid_encoding?

      raw.encode(Encoding::UTF_8)
    end

    def read_us_varchar
      char_count = read_uint16_le
      return ''.encode(Encoding::UTF_8) if char_count.zero?

      raw = read_bytes(char_count * 2).force_encoding(Encoding::UTF_16LE)
      raise ProtocolError, 'Invalid UTF-16LE sequence in TDS token' unless raw.valid_encoding?

      raw.encode(Encoding::UTF_8)
    end

    def send_attention
      ensure_open!
      packet = build_header(PACKET_ATTENTION, STATUS_EOM, HEADER_SIZE)
      deadline = monotonic_deadline([@timeout || 5, 5].max)
      write_transport(packet, deadline)
    end

    private

    def ensure_open!
      if closed?
        raise connection_error('closed connection', db_error_number: 20047, severity: 9)
      end
    end

    def ensure_available(count)
      while @incoming_buffer.bytesize - @incoming_offset < count
        read_next_stream_packet
      end
    end

    def read_next_stream_packet
      if @incoming_eom
        raise connection_error('Unexpected EOF reading TDS response stream')
      end

      deadline = current_deadline
      header = read_transport_exact(HEADER_SIZE, deadline)
      packet_type, status, total_length, _spid, _packet_id, _window = header.unpack('CCnnCC')
      unless packet_type == PACKET_TABULAR_RESULT
        raise ProtocolError, "Expected TABULAR_RESULT (0x04) packet, got 0x#{packet_type.to_s(16)}"
      end
      if total_length < HEADER_SIZE
        raise ProtocolError, "Invalid TDS packet length #{total_length} (< #{HEADER_SIZE})"
      end

      payload_length = total_length - HEADER_SIZE
      payload = payload_length > 0 ? read_transport_exact(payload_length, deadline) : String.new(encoding: Encoding::BINARY)

      @incoming_packet_type = packet_type
      @incoming_eom = (status & STATUS_EOM) != 0

      if @incoming_offset >= @incoming_buffer.bytesize
        @incoming_buffer = payload
        @incoming_offset = 0
      else
        if @incoming_offset > 0
          @incoming_buffer = @incoming_buffer.byteslice(@incoming_offset, @incoming_buffer.bytesize - @incoming_offset)
          @incoming_offset = 0
        end
        @incoming_buffer << payload
      end
    end

    def build_header(packet_type, status, total_length)
      packet_id = @next_packet_id
      @next_packet_id = (@next_packet_id & 0xFF) + 1
      @next_packet_id = 1 if @next_packet_id > 255
      [packet_type, status, total_length, 0, packet_id, 0].pack('CCnnCC')
    end

    def write_transport(bytes, deadline)
      if prelogin_tls_active?
        offset = 0
        total = bytes.bytesize
        while offset < total
          result = @ssl_socket.write_nonblock(bytes.byteslice(offset, total - offset), exception: false)
          drain_bridge_to_tcp(deadline)
          case result
          when :wait_readable
            feed_bridge_from_tcp(deadline)
          when :wait_writable
            wait_writable(@tcp_socket, deadline, 'Adaptive Server connection timed out')
          else
            offset += result
          end
        end
        drain_bridge_to_tcp(deadline)
      else
        write_all_nonblock(@tcp_socket, bytes, deadline)
      end
    rescue OpenSSL::SSL::SSLError => error
      raise connection_error("TLS write failed: #{error.message}", db_error_number: 20047, severity: 9)
    end

    def read_transport_exact(length, deadline)
      if prelogin_tls_active?
        buffer = String.new(encoding: Encoding::BINARY)
        remaining = length
        while remaining > 0
          result = @ssl_socket.read_nonblock(remaining, exception: false)
          case result
          when :wait_readable
            drain_bridge_to_tcp(deadline)
            feed_bridge_from_tcp(deadline)
          when :wait_writable
            drain_bridge_to_tcp(deadline)
          when nil
            raise connection_error('Unexpected EOF on TLS stream')
          else
            buffer << result
            remaining -= result.bytesize
          end
        end
        buffer
      else
        read_exact_raw(@tcp_socket, length, deadline)
      end
    rescue OpenSSL::SSL::SSLError => error
      raise connection_error("TLS read failed: #{error.message}", db_error_number: 20047, severity: 9)
    end

    def drain_bridge_as_prelogin_packets(deadline)
      combined = String.new(encoding: Encoding::BINARY)
      loop do
        chunk = @bridge_socket.read_nonblock(16_384, exception: false)
        break if chunk == :wait_readable || chunk.nil?

        combined << chunk
      end
      return if combined.empty?

      send_message_raw(PACKET_PRELOGIN, combined, deadline)
    end

    def send_message_raw(packet_type, payload, deadline)
      max_payload = [@packet_size - HEADER_SIZE, 1].max
      offset = 0
      remaining = payload.bytesize
      while remaining > 0
        chunk_size = remaining > max_payload ? max_payload : remaining
        remaining -= chunk_size
        status = remaining.zero? ? STATUS_EOM : STATUS_NORMAL
        packet = build_header(packet_type, status, HEADER_SIZE + chunk_size)
        packet << payload.byteslice(offset, chunk_size)
        offset += chunk_size
        write_all_nonblock(@tcp_socket, packet, deadline)
      end
    end

    def drain_bridge_to_tcp(deadline)
      loop do
        chunk = @bridge_socket.read_nonblock(16_384, exception: false)
        break if chunk == :wait_readable || chunk.nil?

        write_all_nonblock(@tcp_socket, chunk, deadline)
      end
    end

    def flush_pending_to_bridge
      written_any = false
      until @pending_bridge_writes.empty?
        written = @bridge_socket.write_nonblock(@pending_bridge_writes, exception: false)
        break if written == :wait_writable

        written_any = true
        @pending_bridge_writes =
          @pending_bridge_writes.byteslice(written, @pending_bridge_writes.bytesize - written)
      end
      written_any
    end

    def feed_bridge_from_tcp(deadline)
      return if flush_pending_to_bridge

      wait_readable(@tcp_socket, deadline, 'Adaptive Server connection timed out')
      chunk = @tcp_socket.read_nonblock(16_384, exception: false)
      return if chunk == :wait_readable
      raise connection_error('DBPROCESS is dead or not enabled', db_error_number: 20047, severity: 9) if chunk.nil?

      @pending_bridge_writes << chunk
      flush_pending_to_bridge
    rescue EOFError, Errno::ECONNRESET, Errno::EPIPE => error
      raise connection_error("DBPROCESS is dead or not enabled: #{error.message}", db_error_number: 20047, severity: 9)
    end

    def read_exact_raw(io, length, deadline)
      buffer = String.new(encoding: Encoding::BINARY)
      remaining = length
      while remaining > 0
        result = io.read_nonblock(remaining, exception: false)
        case result
        when :wait_readable
          wait_readable(io, deadline, 'Adaptive Server connection timed out')
        when :wait_writable
          wait_writable(io, deadline, 'Adaptive Server connection timed out')
        when nil
          raise connection_error('DBPROCESS is dead or not enabled', db_error_number: 20047, severity: 9)
        else
          buffer << result
          remaining -= result.bytesize
        end
      end
      buffer
    rescue EOFError, Errno::ECONNRESET, Errno::EPIPE => error
      raise connection_error("DBPROCESS is dead or not enabled: #{error.message}", db_error_number: 20047, severity: 9)
    end

    def write_all_nonblock(io, bytes, deadline)
      offset = 0
      total = bytes.bytesize
      while offset < total
        result = io.write_nonblock(bytes.byteslice(offset, total - offset), exception: false)
        case result
        when :wait_writable
          wait_writable(io, deadline, 'Adaptive Server connection timed out')
        when :wait_readable
          wait_readable(io, deadline, 'Adaptive Server connection timed out')
        else
          offset += result
        end
      end
    rescue EOFError, Errno::ECONNRESET, Errno::EPIPE => error
      raise connection_error("DBPROCESS is dead or not enabled: #{error.message}", db_error_number: 20047, severity: 9)
    end

    def wait_readable(io, deadline, message)
      remaining = remaining_seconds(deadline, message)
      ready = IO.select([io], nil, nil, remaining)
      raise timeout_error(message) if ready.nil?
    end

    def wait_writable(io, deadline, message)
      remaining = remaining_seconds(deadline, message)
      ready = IO.select(nil, [io], nil, remaining)
      raise timeout_error(message) if ready.nil?
    end

    def remaining_seconds(deadline, message)
      return nil if deadline.nil?

      remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
      raise timeout_error(message) if remaining <= 0

      remaining
    end

    def monotonic_deadline(seconds)
      Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
    end

    def connect_tcp_socket
      Socket.tcp(@host, @port, connect_timeout: @login_timeout)
    end

    def connection_error(message, db_error_number: 20009, severity: 9)
      error = ConnectionError.new(message)
      error.source = 'error'
      error.db_error_number = db_error_number
      error.severity = severity
      error
    end

    def timeout_error(message)
      error = TimeoutError.new(message)
      error.source = 'error'
      error.db_error_number = 20003
      error.severity = 6
      error
    end

    def safe_close(io)
      io&.close unless io.nil? || io.closed?
    rescue IOError, SystemCallError
      nil
    end
  end
end
