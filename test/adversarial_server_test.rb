# frozen_string_literal: true

require 'socket'
require_relative 'test_helper'

class AdversarialServerTest < Minitest::Test
  def send_tds(socket, packet_type, payload, packet_size: 4096)
    max_payload = packet_size - 8
    offset = 0
    packet_id = 1
    remaining = payload.bytesize
    if remaining.zero?
      socket.write([packet_type, 0x01, 8, 0, packet_id, 0].pack('CCnnCC'))
      return
    end
    while remaining > 0
      chunk = remaining > max_payload ? max_payload : remaining
      remaining -= chunk
      status = remaining.zero? ? 0x01 : 0x00
      socket.write([packet_type, status, chunk + 8, 0, packet_id, 0].pack('CCnnCC'))
      socket.write(payload.byteslice(offset, chunk))
      offset += chunk
      packet_id = (packet_id % 255) + 1
    end
  end

  def read_tds(socket)
    combined = String.new(encoding: Encoding::BINARY)
    packet_type = nil
    loop do
      header = socket.read(8)
      return nil if header.nil? || header.bytesize < 8

      packet_type, status, total_length = header.unpack('CCn')
      body = socket.read(total_length - 8)
      combined << body if body
      break if (status & 0x01) != 0
    end
    [packet_type, combined]
  end

  def prelogin_response(encryption: PureTds::Prelogin::ENCRYPT_NOT_SUP)
    PureTds::Prelogin.build(encryption: encryption)
  end

  def loginack_token
    name = 'SQL Server'.encode(Encoding::UTF_16LE).b
    body = [1, 0x7400_0004, name.bytesize / 2].pack('CNC') + name + [16, 0, 1000, 0].pack('CCCC')
    [0xAD, body.bytesize].pack('Cv') + body
  end

  def done_token(status: 0, row_count: 0)
    [0xFD, status, 0, row_count].pack('CvvQ<')
  end

  def test_wide_nvarchar_row_metadata_exceeding_4gb_logical_width
    server = TCPServer.new('127.0.0.1', 0)
    port = server.addr[1]
    thread = Thread.new do
      socket = server.accept
      read_tds(socket) # PRELOGIN
      send_tds(socket, 0x04, prelogin_response)
      read_tds(socket) # LOGIN7
      send_tds(socket, 0x04, loginack_token + done_token)
      read_tds(socket) # SQL_BATCH

      column_count = 1_200
      metadata = [0x81, column_count].pack('Cv')
      row_payload = [0xD1].pack('C')
      collation = [0x0409, 0].pack('VC')
      column_count.times do |index|
        name = "c#{index}".encode(Encoding::UTF_16LE).b
        metadata << [0, 0x09, 0xE7, 8000].pack('VvCv')
        metadata << collation
        metadata << [name.bytesize / 2].pack('C') << name
        # Encode NULL (0xFFFF) for most columns, 'ok' for first and last.
        if index == 0 || index == column_count - 1
          val = 'ok'.encode(Encoding::UTF_16LE).b
          row_payload << [val.bytesize].pack('v') << val
        else
          row_payload << [0xFFFF].pack('v')
        end
      end

      send_tds(socket, 0x04, metadata + row_payload + done_token(status: 0x10, row_count: 1))
      socket.close
    end

    client = PureTds::Client.new(
      host: '127.0.0.1',
      port: port,
      username: 'u',
      password: 'p',
      encrypt: false,
    )
    rows = client.execute('SELECT * FROM wide_evil').each
    assert_equal 1, rows.length
    assert_equal 'ok', rows[0]['c0']
    assert_equal 'ok', rows[0]['c1199']
    assert_nil rows[0]['c500']
    client.close
  ensure
    server&.close
    thread&.join(2)
  end

  def test_plp_allocation_bomb_is_rejected_without_allocating
    server = TCPServer.new('127.0.0.1', 0)
    port = server.addr[1]
    thread = Thread.new do
      socket = server.accept
      read_tds(socket)
      send_tds(socket, 0x04, prelogin_response)
      read_tds(socket)
      send_tds(socket, 0x04, loginack_token + done_token)
      read_tds(socket)

      name = 'blob'.encode(Encoding::UTF_16LE).b
      metadata = [0x81, 1, 0, 0x09, 0xA5, 0xFFFF, name.bytesize / 2].pack('CvVvCvC') + name
      # Declare 1.5 GiB PLP total length and close immediately.
      bomb = [0xD1, 0x6000_0000].pack('CQ<') + 'tiny'.b
      send_tds(socket, 0x04, metadata + bomb)
      socket.close
    end

    client = PureTds::Client.new(host: '127.0.0.1', port: port, username: 'u', password: 'p', encrypt: false)
    assert_raises(PureTds::ProtocolError) do
      client.execute('SELECT blob FROM bomb').each
    end
    refute client.active?
  ensure
    server&.close
    thread&.join(2)
  end

  def test_malformed_packet_length_below_header_size
    server = TCPServer.new('127.0.0.1', 0)
    port = server.addr[1]
    thread = Thread.new do
      socket = server.accept
      read_tds(socket)
      socket.write([0x04, 0x01, 5, 0, 1, 0].pack('CCnnCC'))
      socket.close
    end

    assert_raises(PureTds::ProtocolError) do
      PureTds::Client.new(host: '127.0.0.1', port: port, username: 'u', password: 'p', encrypt: false)
    end
  ensure
    server&.close
    thread&.join(2)
  end

  def test_utf16_surrogate_pair_split_across_tds_packets
    server = TCPServer.new('127.0.0.1', 0)
    port = server.addr[1]
    thread = Thread.new do
      socket = server.accept
      read_tds(socket)
      send_tds(socket, 0x04, prelogin_response)
      read_tds(socket)
      send_tds(socket, 0x04, loginack_token + done_token)
      read_tds(socket)

      name = 's'.encode(Encoding::UTF_16LE).b
      collation = [0x0409, 0].pack('VC')
      metadata = [0x81, 1, 0, 0x09, 0xE7, 8000].pack('CvVvCv') + collation + [name.bytesize / 2].pack('C') + name
      text = (('a' * 2040) + '😍' + 'z').encode(Encoding::UTF_16LE).b
      row = [0xD1, text.bytesize].pack('Cv') + text
      # Force tiny 64-byte packets so surrogate pairs split right across packet headers.
      send_tds(socket, 0x04, metadata + row + done_token, packet_size: 64)
      socket.close
    end

    client = PureTds::Client.new(host: '127.0.0.1', port: port, username: 'u', password: 'p', encrypt: false)
    rows = client.execute('SELECT s').each
    assert_equal(('a' * 2040) + '😍' + 'z', rows[0]['s'])
    client.close
  ensure
    server&.close
    thread&.join(2)
  end

  def test_azure_routing_redirect_loop_is_bounded
    server = TCPServer.new('127.0.0.1', 0)
    port = server.addr[1]
    thread = Thread.new do
      4.times do
        socket = server.accept
        read_tds(socket)
        send_tds(socket, 0x04, prelogin_response)
        read_tds(socket)
        host_utf16 = '127.0.0.1'.encode(Encoding::UTF_16LE).b
        routing = [0, port, host_utf16.bytesize / 2].pack('Cvv') + host_utf16
        envchange_body = [20, routing.bytesize].pack('Cv') + routing
        envchange = [0xE3, envchange_body.bytesize].pack('Cv') + envchange_body
        send_tds(socket, 0x04, envchange + loginack_token + done_token)
        socket.close
      end
    rescue IOError, Errno::ECONNRESET, Errno::EPIPE
      nil
    end

    error = assert_raises(PureTds::ProtocolError) do
      PureTds::Client.new(host: '127.0.0.1', port: port, username: 'u', password: 'p', encrypt: false)
    end
    assert_match(/redirects/i, error.message)
  ensure
    server&.close
    thread&.join(2)
  end

  def test_attention_cancel_race_drains_normal_done_and_done_attn
    server = TCPServer.new('127.0.0.1', 0)
    port = server.addr[1]
    thread = Thread.new do
      socket = server.accept
      read_tds(socket)
      send_tds(socket, 0x04, prelogin_response)
      read_tds(socket)
      send_tds(socket, 0x04, loginack_token + done_token)

      read_tds(socket) # SQL_BATCH 1
      name = 'n'.encode(Encoding::UTF_16LE).b
      metadata = [0x81, 1, 0, 0x09, 0x38, name.bytesize / 2].pack('CvVvCC') + name
      # Send metadata + 2 rows in first packet (no EOM), then wait for ATTENTION.
      partial = metadata + [0xD1, 1, 0xD1, 2].pack('Cl<Cl<')
      socket.write([0x04, 0x00, partial.bytesize + 8, 0, 1, 0].pack('CCnnCC') + partial)

      packet_type, = read_tds(socket)
      raise "expected ATTENTION (0x06), got #{packet_type}" unless packet_type == 0x06

      # Simulate race: server emits normal DONE (EOM) followed by separate DONE_ATTN (EOM).
      send_tds(socket, 0x04, done_token(status: 0x10, row_count: 2))
      send_tds(socket, 0x04, done_token(status: 0x20, row_count: 0))

      read_tds(socket) # SQL_BATCH 2
      send_tds(socket, 0x04, metadata + [0xD1, 99].pack('Cl<') + done_token(status: 0x10, row_count: 1))
      socket.close
    end

    client = PureTds::Client.new(host: '127.0.0.1', port: port, username: 'u', password: 'p', encrypt: false)
    result = client.execute('SELECT n FROM big')
    assert_equal ['n'], result.fields
    assert result.cancel
    refute client.sqlsent?
    assert_equal [{ 'n' => 99 }], client.execute('SELECT 99 AS n').each
    client.close
  ensure
    server&.close
    thread&.join(2)
  end
end
