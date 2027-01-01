# frozen_string_literal: true

require 'openssl'
require 'socket'
require_relative 'test_helper'

class TlsInPreloginTest < Minitest::Test
  def generate_self_signed_cert(common_name: '127.0.0.1')
    key = OpenSSL::PKey::RSA.new(2048)
    name = OpenSSL::X509::Name.parse("/CN=#{common_name}")
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    cert.subject = name
    cert.issuer = name
    cert.public_key = key.public_key
    cert.not_before = Time.now - 3600
    cert.not_after = Time.now + 86_400

    factory = OpenSSL::X509::ExtensionFactory.new
    factory.subject_certificate = cert
    factory.issuer_certificate = cert
    cert.add_extension(factory.create_extension('basicConstraints', 'CA:TRUE', true))
    cert.add_extension(factory.create_extension('subjectAltName', 'IP:127.0.0.1,DNS:localhost', false))
    cert.sign(key, OpenSSL::Digest.new('SHA256'))
    [cert, key]
  end

  def read_tds_message(io)
    combined = String.new(encoding: Encoding::BINARY)
    packet_type = nil
    loop do
      header = io.read(8)
      return nil if header.nil? || header.bytesize < 8

      packet_type, status, total_length = header.unpack('CCn')
      body = io.read(total_length - 8)
      combined << body if body
      break if (status & 0x01) != 0
    end
    [packet_type, combined]
  end

  def write_tds_message(io, packet_type, payload, packet_size: 4096)
    max_payload = packet_size - 8
    offset = 0
    packet_id = 1
    remaining = payload.bytesize
    while remaining > 0
      chunk = remaining > max_payload ? max_payload : remaining
      remaining -= chunk
      status = remaining.zero? ? 0x01 : 0x00
      io.write([packet_type, status, chunk + 8, 0, packet_id, 0].pack('CCnnCC'))
      io.write(payload.byteslice(offset, chunk))
      offset += chunk
      packet_id = (packet_id % 255) + 1
    end
  end

  def loginack_and_done
    name = 'SQL Server'.encode(Encoding::UTF_16LE).b
    body = [1, 0x7400_0004, name.bytesize / 2].pack('CNC') + name + [16, 0, 1000, 0].pack('CCCC')
    [0xAD, body.bytesize].pack('Cv') + body + [0xFD, 0, 0, 0].pack('CvvQ<')
  end

  def test_tds_74_tls_in_prelogin_full_session_encryption
    cert, key = generate_self_signed_cert
    ssl_context = OpenSSL::SSL::SSLContext.new
    ssl_context.cert = cert
    ssl_context.key = key
    ssl_context.min_version = OpenSSL::SSL::TLS1_2_VERSION
    ssl_context.max_version = OpenSSL::SSL::TLS1_2_VERSION

    server = TCPServer.new('127.0.0.1', 0)
    port = server.addr[1]

    thread = Thread.new do
      tcp_socket = server.accept
      # Step 1: Plaintext PRELOGIN exchange negotiating ENCRYPT_ON.
      prelogin_type, = read_tds_message(tcp_socket)
      raise "expected PRELOGIN, got #{prelogin_type}" unless prelogin_type == 0x12

      write_tds_message(tcp_socket, 0x04, PureTds::Prelogin.build(encryption: PureTds::Prelogin::ENCRYPT_ON))

      # Step 2: Server-side TLS handshake wrapped inside TDS 0x12 packets.
      ssl_side, bridge_side = UNIXSocket.pair
      ssl_socket = OpenSSL::SSL::SSLSocket.new(ssl_side, ssl_context)
      ssl_socket.sync_close = true
      loop do
        result = ssl_socket.accept_nonblock(exception: false)
        loop do
          out = bridge_side.read_nonblock(16_384, exception: false)
          break if out == :wait_readable || out.nil?

          write_tds_message(tcp_socket, 0x12, out)
        end
        case result
        when :wait_readable
          type, payload = read_tds_message(tcp_socket)
          raise "expected 0x12 during handshake, got #{type}" unless type == 0x12

          bridge_side.write(payload)
        when :wait_writable
          IO.select(nil, [ssl_side], nil, 2)
        else
          break
        end
      end

      # Step 3: Post-handshake raw TLS records carry LOGIN7 and SQL_BATCH.
      read_tls_tds = lambda do
        combined = String.new(encoding: Encoding::BINARY)
        packet_type = nil
        read_exact = lambda do |n|
          buf = String.new(encoding: Encoding::BINARY)
          while buf.bytesize < n
            r = ssl_socket.read_nonblock(n - buf.bytesize, exception: false)
            if r == :wait_readable
              chunk = tcp_socket.readpartial(16_384)
              bridge_side.write(chunk)
            else
              buf << r
            end
          end
          buf
        end
        loop do
          header = read_exact.call(8)
          packet_type, status, total_length = header.unpack('CCn')
          combined << read_exact.call(total_length - 8)
          break if (status & 0x01) != 0
        end
        [packet_type, combined]
      end

      write_tls_tds = lambda do |type, payload|
        max_payload = 4088
        offset = 0
        packet_id = 1
        remaining = payload.bytesize
        while remaining > 0
          chunk = remaining > max_payload ? max_payload : remaining
          remaining -= chunk
          status = remaining.zero? ? 0x01 : 0x00
          pkt = [type, status, chunk + 8, 0, packet_id, 0].pack('CCnnCC') + payload.byteslice(offset, chunk)
          offset += chunk
          packet_id = (packet_id % 255) + 1

          pkt_offset = 0
          while pkt_offset < pkt.bytesize
            w = ssl_socket.write_nonblock(pkt.byteslice(pkt_offset, pkt.bytesize - pkt_offset), exception: false)
            loop do
              out = bridge_side.read_nonblock(16_384, exception: false)
              break if out == :wait_readable || out.nil?

              tcp_socket.write(out)
            end
            if w == :wait_writable
              IO.select(nil, [ssl_side], nil, 2)
            else
              pkt_offset += w
            end
          end
        end
        loop do
          out = bridge_side.read_nonblock(16_384, exception: false)
          break if out == :wait_readable || out.nil?

          tcp_socket.write(out)
        end
      end

      login_type, = read_tls_tds.call
      raise "expected LOGIN7, got #{login_type}" unless login_type == 0x10

      write_tls_tds.call(0x04, loginack_and_done)

      batch_type, = read_tls_tds.call
      raise "expected SQL_BATCH, got #{batch_type}" unless batch_type == 0x01

      col_name = 'secret'.encode(Encoding::UTF_16LE).b
      metadata = [0x81, 1, 0, 0x09, 0x38, col_name.bytesize / 2].pack('CvVvCC') + col_name
      row = [0xD1, 777].pack('Cl<')
      done = [0xFD, 0x10, 0, 1].pack('CvvQ<')
      write_tls_tds.call(0x04, metadata + row + done)

      # Stream a 256 KB multi-packet payload over TDS 7.4 TLS-in-Prelogin to
      # verify the UNIXSocket.pair bridge never deadlocks on small OS buffers.
      batch_type2, = read_tls_tds.call
      raise "expected SQL_BATCH 2, got #{batch_type2}" unless batch_type2 == 0x01

      big_name = 'big'.encode(Encoding::UTF_16LE).b
      big_meta = [0x81, 1, 0, 0x09, 0xA5, 0xFFFF, big_name.bytesize / 2].pack('CvVvCvC') + big_name
      big_body = ('X' * 262_144).b
      big_row = [0xD1, big_body.bytesize, big_body.bytesize].pack('CQ<V') + big_body + [0].pack('V')
      write_tls_tds.call(0x04, big_meta + big_row + done)

      ssl_socket.close
      bridge_side.close
      tcp_socket.close
    end

    cert_file = File.join('/tmp', "pure_tds_test_cert_#{Process.pid}.pem")
    File.write(cert_file, cert.to_pem)
    client = PureTds::Client.new(
      host: '127.0.0.1',
      port: port,
      username: 'sa',
      password: 'secret',
      encrypt: true,
      verify_certificate: true,
      ca_file: cert_file,
    )
    rows = client.execute('SELECT 777 AS secret').each
    assert_equal [{ 'secret' => 777 }], rows
    big_rows = client.execute('SELECT big FROM large_table').each
    assert_equal 262_144, big_rows.first['big'].bytesize
    client.close
  ensure
    File.unlink(cert_file) if cert_file && File.exist?(cert_file)
    server&.close
    thread&.join(3)
  end
end
