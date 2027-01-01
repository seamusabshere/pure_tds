# frozen_string_literal: true

require 'socket'
require_relative 'test_helper'

# Wire-protocol unit tests ported from tediousjs/tedious (test/unit/**).
class TediousUnitTest < Minitest::Test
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

  def build_envchange_token(env_type, new_value, old_value)
    new_utf16 = new_value.encode(Encoding::UTF_16LE).b
    old_utf16 = old_value.encode(Encoding::UTF_16LE).b
    body = [env_type, new_utf16.bytesize / 2].pack('CC') + new_utf16 +
           [old_utf16.bytesize / 2].pack('C') + old_utf16
    [0xE3, body.bytesize].pack('Cv') + body
  end

  def build_prelogin_with_encryption(*values)
    data_offset = (5 * (1 + values.length)) + 1
    header = [0x00, data_offset, 6].pack('Cnn')
    data = [1, 0, 0, 0, 0].pack('CCCCn')
    values.each_with_index do |enc_value, index|
      header << [0x01, data_offset + 6 + index, 1].pack('Cnn')
      data << [enc_value].pack('C')
    end
    header << [0xFF].pack('C') << data
  end

  def loginack_token
    name = 'SQL Server'.encode(Encoding::UTF_16LE).b
    body = [1, 0x7400_0004, name.bytesize / 2].pack('CNC') + name + [16, 0, 1000, 0].pack('CCCC')
    [0xAD, body.bytesize].pack('Cv') + body
  end

  def done_token(status: 0, row_count: 0)
    [0xFD, status, 0, row_count].pack('CvvQ<')
  end

  def with_server(&block)
    server = TCPServer.new('127.0.0.1', 0)
    port = server.addr[1]
    thread = Thread.new do
      socket = server.accept
      block.call(socket)
    rescue EOFError, IOError, Errno::ECONNRESET, Errno::EPIPE
      nil
    ensure
      socket&.close unless socket.nil? || socket.closed?
    end
    [port, server, thread]
  end

  def test_envchange_database_and_packet_size_validation
    db_bytes = build_envchange_token(1, 'new', 'old')
    token = PureTds::TokenStream.new(BinaryPacketReader.new(db_bytes)).read_token
    assert_equal :envchange, token[0]
    assert_equal 'old', token[1][:old_value]
    assert_equal 'new', token[1][:new_value]

    %w[512 2048 32767].each do |valid_size|
      bytes = build_envchange_token(4, valid_size, '4096')
      parsed = PureTds::TokenStream.new(BinaryPacketReader.new(bytes)).read_token
      assert_equal valid_size, parsed[1][:new_value]
      assert_equal '4096', parsed[1][:old_value]
    end

    ['8', '0', '-1', '511', '32768', '', 'abc', '4096abc', '1024.5'].each do |invalid_size|
      bytes = build_envchange_token(4, invalid_size, '4096')
      error = assert_raises(PureTds::ProtocolError, "Expected invalid packet size error for #{invalid_size.inspect}") do
        PureTds::TokenStream.new(BinaryPacketReader.new(bytes)).read_token
      end
      assert_match(/invalid packet size/i, error.message)
    end

    unknown = [0xE3, 1, 0xFF].pack('CvC')
    assert_raises(PureTds::ProtocolError) do
      PureTds::TokenStream.new(BinaryPacketReader.new(unknown)).read_token
    end
  end

  def test_rerouting_uses_us_varchar_hostname
    target_port, target_server, target_thread = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, PureTds::Prelogin.build(encryption: PureTds::Prelogin::ENCRYPT_NOT_SUP))
      read_tds(socket)
      send_tds(socket, 0x04, loginack_token + done_token)
      read_tds(socket)
      col = 'ok'.encode(Encoding::UTF_16LE).b
      meta = [0x81, 1, 0, 0x09, PureTds::Types::TYPE_INT4, col.bytesize / 2].pack('CvVvCC') + col
      send_tds(socket, 0x04, meta + [0xD1, 42].pack('Cl<') + done_token(status: 0x10, row_count: 1))
    end

    router_port, router_server, router_thread = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, PureTds::Prelogin.build(encryption: PureTds::Prelogin::ENCRYPT_NOT_SUP))
      read_tds(socket)
      host_utf16 = '127.0.0.1'.encode(Encoding::UTF_16LE).b
      # [MS-TDS] 2.2.7.9: AlternateServer is US_VARCHAR (2-byte length prefix).
      routing_val = [0, target_port, host_utf16.bytesize / 2].pack('Cvv') + host_utf16
      env_body = [20, routing_val.bytesize].pack('Cv') + routing_val + [0].pack('v')
      env_token = [0xE3, env_body.bytesize].pack('Cv') + env_body
      send_tds(socket, 0x04, loginack_token + env_token + done_token)
    end

    client = PureTds::Client.new(host: '127.0.0.1', port: router_port, username: 'u', password: 'p', encrypt: false)
    assert_equal [{ 'ok' => 42 }], client.execute('SELECT 42 AS ok').each
    client.close
  ensure
    router_server&.close
    target_server&.close
    router_thread&.join(2)
    target_thread&.join(2)
  end

  def test_colinfo_hides_browse_key_columns_and_rejects_malformed_token
    port, server, thread = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, PureTds::Prelogin.build(encryption: PureTds::Prelogin::ENCRYPT_NOT_SUP))
      read_tds(socket)
      send_tds(socket, 0x04, loginack_token + done_token)
      read_tds(socket)

      name_col = 'name'.encode(Encoding::UTF_16LE).b
      id_col = 'id'.encode(Encoding::UTF_16LE).b
      collation = [0x0409, 0].pack('VC')
      meta = [0x81, 2].pack('Cv') +
             [0, 0x09, PureTds::Types::TYPE_NVARCHAR, 100].pack('VvCv') + collation + [name_col.bytesize / 2].pack('C') + name_col +
             [0, 0x09, PureTds::Types::TYPE_INT4, id_col.bytesize / 2].pack('VvCC') + id_col

      tabname_str = '#browse'.encode(Encoding::UTF_16LE).b
      tabname_body = [1, tabname_str.bytesize / 2].pack('Cv') + tabname_str
      tabname = [0xA4, tabname_body.bytesize].pack('Cv') + tabname_body

      # Column 1 visible, column 2 hidden key (status 0x08 | 0x10).
      colinfo_body = [1, 1, 0x00, 2, 1, 0x18].pack('CCCCCC')
      colinfo = [0xA5, colinfo_body.bytesize].pack('Cv') + colinfo_body

      val1 = 'alice'.encode(Encoding::UTF_16LE).b
      row1 = [0xD1, val1.bytesize].pack('Cv') + val1 + [101].pack('l<')
      send_tds(socket, 0x04, meta + tabname + colinfo + row1 + done_token(status: 0x10, row_count: 1))
    end

    client = PureTds::Client.new(host: '127.0.0.1', port: port, username: 'u', password: 'p', encrypt: false)
    result = client.execute('SELECT [name] FROM #browse FOR BROWSE')
    assert_equal [{ 'name' => 'alice' }], result.each
    assert_equal ['name'], result.fields
    client.close

    # Malformed COLINFO (truncated byte).
    malformed = [0xA5, 2, 1, 1].pack('CvCC')
    assert_raises(PureTds::ProtocolError) do
      PureTds::TokenStream.new(BinaryPacketReader.new(malformed)).read_token
    end
  ensure
    server&.close
    thread&.join(2)
  end

  def test_vector_type_float32_float16_null_and_validation
    # float32 vector(3)
    meta_f32 = [PureTds::Types::TYPE_VECTOR, 8 + 12, PureTds::Types::VECTOR_DIM_FLOAT32].pack('CvC')
    col_f32 = PureTds::Types.read_type_info(BinaryPacketReader.new(meta_f32))
    payload_f32 = [0xA9, 0x01, 3, 0x00, 0, 0, 0].pack('CCvCCCC') + [1.0, 2.5, -3.25].pack('eee')
    decoded_f32 = PureTds::Types.read_value(
      BinaryPacketReader.new([payload_f32.bytesize].pack('v') + payload_f32),
      col_f32,
      timezone: :utc,
      client_encoding: Encoding::UTF_8,
    )
    assert_equal [1.0, 2.5, -3.25], decoded_f32

    # float16 vector(2): 1.0 (0x3C00), -2.0 (0xC000)
    meta_f16 = [PureTds::Types::TYPE_VECTOR, 8 + 4, PureTds::Types::VECTOR_DIM_FLOAT16].pack('CvC')
    col_f16 = PureTds::Types.read_type_info(BinaryPacketReader.new(meta_f16))
    payload_f16 = [0xA9, 0x01, 2, 0x01, 0, 0, 0].pack('CCvCCCC') + [0x3C00, 0xC000].pack('vv')
    decoded_f16 = PureTds::Types.read_value(
      BinaryPacketReader.new([payload_f16.bytesize].pack('v') + payload_f16),
      col_f16,
      timezone: :utc,
      client_encoding: Encoding::UTF_8,
    )
    assert_equal [1.0, -2.0], decoded_f16

    # NULL vector
    assert_nil PureTds::Types.read_value(
      BinaryPacketReader.new([0xFFFF].pack('v')),
      col_f32,
      timezone: :utc,
      client_encoding: Encoding::UTF_8,
    )

    # Bad layout version rejected
    bad_payload = [0xAA, 0x01, 3, 0x00, 0, 0, 0].pack('CCvCCCC') + [1.0, 2.0, 3.0].pack('eee')
    assert_raises(PureTds::ProtocolError) do
      PureTds::Types.read_value(
        BinaryPacketReader.new([bad_payload.bytesize].pack('v') + bad_payload),
        col_f32,
        timezone: :utc,
        client_encoding: Encoding::UTF_8,
      )
    end
  end

  def test_stream_parser_1_byte_at_a_time_packet_framing
    port, server, thread = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, PureTds::Prelogin.build(encryption: PureTds::Prelogin::ENCRYPT_NOT_SUP))
      read_tds(socket)
      send_tds(socket, 0x04, loginack_token + done_token)
      read_tds(socket)

      col = 'msg'.encode(Encoding::UTF_16LE).b
      collation = [0x0409, 0].pack('VC')
      meta = [0x81, 1, 0, 0x09, PureTds::Types::TYPE_NVARCHAR, 100].pack('CvVvCv') +
             collation + [col.bytesize / 2].pack('C') + col
      text = 'hello 🚀 world'.encode(Encoding::UTF_16LE).b
      row = [0xD1, text.bytesize].pack('Cv') + text
      # 9-byte packet_size => 1 byte of TDS payload per packet!
      send_tds(socket, 0x04, meta + row + done_token(status: 0x10, row_count: 1), packet_size: 9)
    end

    client = PureTds::Client.new(host: '127.0.0.1', port: port, username: 'u', password: 'p', encrypt: false)
    assert_equal [{ 'msg' => 'hello 🚀 world' }], client.execute('SELECT msg').each
    client.close
  ensure
    server&.close
    thread&.join(2)
  end

  def test_prelogin_encryption_malformed_and_duplicate_options_rejected
    # Duplicate ENCRYPTION
    assert_raises(PureTds::ProtocolError) { PureTds::Prelogin.parse(build_prelogin_with_encryption(1, 0)) }
    assert_raises(PureTds::ProtocolError) { PureTds::Prelogin.parse(build_prelogin_with_encryption(1, 1)) }

    # Zero-length ENCRYPTION
    zero_len = build_prelogin_with_encryption(1)
    zero_len[8, 2] = [0].pack('n')
    assert_raises(PureTds::ProtocolError) { PureTds::Prelogin.parse(zero_len) }

    # Excess-length ENCRYPTION
    excess_len = build_prelogin_with_encryption(1)
    excess_len[8, 2] = [2].pack('n')
    assert_raises(PureTds::ProtocolError) { PureTds::Prelogin.parse(excess_len) }

    # Offset pointing inside option descriptor table
    bad_offset = build_prelogin_with_encryption(1)
    bad_offset[6, 2] = [5].pack('n')
    assert_raises(PureTds::ProtocolError) { PureTds::Prelogin.parse(bad_offset) }

    # Server requiring encryption when client sets encrypt: false
    port, server, thread = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, build_prelogin_with_encryption(PureTds::Prelogin::ENCRYPT_ON))
    end
    error = assert_raises(PureTds::ConnectionError) do
      PureTds::Client.new(host: '127.0.0.1', port: port, username: 'u', password: 'p', encrypt: false)
    end
    assert_match(/requires encryption/i, error.message)
  ensure
    server&.close
    thread&.join(2)
  end

  def test_encryption_routing_downgrade_rejected
    port, server, thread = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, build_prelogin_with_encryption(PureTds::Prelogin::ENCRYPT_NOT_SUP))
    end
    assert_raises(PureTds::ConnectionError) do
      PureTds::Client.new(host: '127.0.0.1', port: port, username: 'u', password: 'p', encrypt: true)
    end
  ensure
    server&.close
    thread&.join(2)
  end
end
