# frozen_string_literal: true

require 'socket'
require_relative 'test_helper'
require 'pure_tds/gem'

class TinytdsCompatTest < Minitest::Test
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

  def prelogin_response
    PureTds::Prelogin.build(encryption: PureTds::Prelogin::ENCRYPT_NOT_SUP)
  end

  def loginack_token(wire_version: PureTds::Login7::TDS_VERSION_74)
    name = 'SQL Server'.encode(Encoding::UTF_16LE).b
    body = [1, wire_version, name.bytesize / 2].pack('CNC') + name + [16, 0, 1000, 0].pack('CCCC')
    [0xAD, body.bytesize].pack('Cv') + body
  end

  def done_token(status: 0, row_count: 0)
    [0xFD, status, 0, row_count].pack('CvvQ<')
  end

  def int_colmetadata(col_name)
    encoded = col_name.encode(Encoding::UTF_16LE).b
    [0x81, 1, 0, 0x09, 0x38, encoded.bytesize / 2].pack('CvVvCC') + encoded
  end

  def int_row(value)
    [0xD1, value].pack('Cl<')
  end

  def info_or_error_token(token_byte, number:, state:, severity:, message:)
    msg_utf16 = message.encode(Encoding::UTF_16LE).b
    body = [number, state, severity, msg_utf16.bytesize / 2].pack('l<CCv') +
           msg_utf16 +
           [0, 0, 1].pack('CCV')
    [token_byte, body.bytesize].pack('Cv') + body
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
    yield_port = port
    [yield_port, server, thread]
  end

  def test_multi_result_sets_and_empty_sets_options
    port, server, thread = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, prelogin_response)
      read_tds(socket)
      send_tds(socket, 0x04, loginack_token + done_token)

      # Query 1: triple select with 1st empty (empty_sets: true)
      read_tds(socket)
      triple_1st_empty =
        int_colmetadata('rs1') + done_token(status: 0x01) +
        int_colmetadata('rs2') + int_row(2) + done_token(status: 0x11, row_count: 1) +
        int_colmetadata('rs3') + int_row(3) + done_token(status: 0x10, row_count: 1)
      send_tds(socket, 0x04, triple_1st_empty)

      # Query 2: triple select with 1st empty (empty_sets: false)
      read_tds(socket)
      send_tds(socket, 0x04, triple_1st_empty)

      # Query 3: single empty result (empty_sets: false)
      read_tds(socket)
      send_tds(socket, 0x04, int_colmetadata('only') + done_token(status: 0x10, row_count: 0))

      # Query 4: two rows to verify frozen key object_id reuse
      read_tds(socket)
      send_tds(socket, 0x04, int_colmetadata('id') + int_row(1) + int_row(2) + done_token(status: 0x10, row_count: 2))
    end

    client = PureTds::Client.new(host: '127.0.0.1', port: port, username: 'u', password: 'p', encrypt: false)

    result1 = client.execute('SELECT triple')
    sets1 = result1.each(empty_sets: true)
    assert_equal [[], [{ 'rs2' => 2 }], [{ 'rs3' => 3 }]], sets1
    assert_equal [['rs1'], ['rs2'], ['rs3']], result1.fields
    assert_equal result1.each.object_id, sets1.object_id

    result2 = client.execute('SELECT triple')
    sets2 = result2.each(empty_sets: false)
    assert_equal [[{ 'rs2' => 2 }], [{ 'rs3' => 3 }]], sets2
    assert_equal [['rs2'], ['rs3']], result2.fields

    result3 = client.execute('SELECT empty')
    assert_equal [], result3.each(empty_sets: false)
    assert_equal ['only'], result3.fields

    result4 = client.execute('SELECT two')
    rows4 = result4.each
    assert_equal rows4.first.keys.map(&:object_id), rows4.last.keys.map(&:object_id)
    assert rows4.first.keys.first.frozen?

    client.close
  ensure
    server&.close
    thread&.join(2)
  end

  def test_canceled_state_return_code_input_validation_and_message_handler
    messages = []
    port, server, thread = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, prelogin_response)
      read_tds(socket)
      send_tds(socket, 0x04, loginack_token + done_token)

      # Query 1: RETURNSTATUS + info + row
      read_tds(socket)
      info = info_or_error_token(0xAB, number: 0, state: 7, severity: 10, message: 'hello info')
      ret = [0x79, 420].pack('Cl<')
      send_tds(socket, 0x04, info + int_colmetadata('one') + int_row(1) + ret + done_token(status: 0x10, row_count: 1))

      # Query 2: plain SELECT resets return_code to nil
      read_tds(socket)
      send_tds(socket, 0x04, int_colmetadata('one') + int_row(1) + done_token(status: 0x10, row_count: 1))

      # Query 3: DML do sets canceled? true
      read_tds(socket)
      send_tds(socket, 0x04, done_token(status: 0x10, row_count: 3))

      # Query 4: cache_rows: false keeps fields, returns [] on second each
      read_tds(socket)
      send_tds(socket, 0x04, int_colmetadata('x') + int_row(5) + done_token(status: 0x10, row_count: 1))

      # Query 5: severity 10 error token goes to message_handler without raising
      read_tds(socket)
      soft_err = info_or_error_token(0xAA, number: 50_000, state: 9, severity: 10, message: 'soft warning')
      send_tds(socket, 0x04, soft_err + done_token(status: 0x10, row_count: 0))

      # Query 6: first: true sets canceled? true
      read_tds(socket)
      send_tds(socket, 0x04, int_colmetadata('n') + int_row(1) + int_row(2) + done_token(status: 0x10, row_count: 2))
    end

    client = PureTds::Client.new(
      host: '127.0.0.1',
      port: port,
      username: 'u',
      password: 'p',
      encrypt: false,
      message_handler: ->(msg) { messages << msg },
    )
    assert_equal false, client.sqlsent?
    assert_equal false, client.canceled?
    assert_nil client.return_code

    assert_raises(TypeError) { client.execute(nil) }
    assert_raises(TypeError) { client.escape(123) }
    assert_equal [], client.execute('').each
    assert_equal false, client.sqlsent?

    res1 = client.execute('EXEC p')
    assert_equal [{ 'one' => 1 }], res1.each
    assert_equal 420, client.return_code
    assert_equal 420, res1.return_code
    assert_equal false, client.canceled?
    assert_equal 'hello info', messages.first.message
    assert_equal 7, messages.first.os_error_number
    assert_equal 'message', messages.first.source

    res2 = client.execute('SELECT 1')
    res2.each
    assert_nil client.return_code
    assert_nil res2.return_code

    assert_equal 3, client.execute('UPDATE t SET x = 1').do
    assert_equal true, client.canceled?
    assert_equal false, client.sqlsent?

    res4 = client.execute('SELECT x')
    collected = []
    res4.each(cache_rows: false) { |row| collected << row }
    assert_equal [{ 'x' => 5 }], collected
    assert_equal [], res4.each
    assert_equal ['x'], res4.fields

    messages.clear
    client.execute('RAISERROR').do
    assert_equal 1, messages.length
    assert_equal 'soft warning', messages.first.message
    assert_equal 9, messages.first.os_error_number

    res6 = client.execute('SELECT n')
    assert_equal [{ 'n' => 1 }], res6.each(first: true)
    assert_equal true, client.canceled?
    assert_equal false, client.sqlsent?

    client.close
  ensure
    server&.close
    thread&.join(2)
  end

  def test_tds_version_validation_username_and_dataserver_precedence
    assert_raises(ArgumentError) { PureTds::Client.new(host: nil, dataserver: nil, username: 'u') }
    assert_raises(ArgumentError) { PureTds::Client.new(host: '127.0.0.1', username: nil) }

    err = assert_raises(PureTds::Error) do
      PureTds::Client.new(host: '127.0.0.1', port: 1, username: 'u', password: 'p', tds_version: '7.1')
    end
    assert_match(/older than 7\.3/i, err.message)

    conn_err = assert_raises(PureTds::Error) do
      PureTds::Client.new(host: '127.0.0.1', port: 1433, dataserver: 'nonexistent.invalid:1433', username: 'u', password: 'p', login_timeout: 2)
    end
    assert_equal 20_009, conn_err.db_error_number
    assert_match(/unavailable or does not exist/i, conn_err.message)
  end

  def test_detect_after_single_row_vs_multi_row_matches_tinytds
    port, server, thread = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, prelogin_response)
      read_tds(socket)
      send_tds(socket, 0x04, loginack_token + done_token)

      # Query 1: 1 row followed by RETURNSTATUS + DONEPROC trailer.
      read_tds(socket)
      ret = [0x79, 0].pack('Cl<')
      send_tds(socket, 0x04, int_colmetadata('id') + int_row(1) + ret + done_token(status: 0x10, row_count: 1))

      # Query 2: follow-up query after 1-row detect succeeds cleanly.
      read_tds(socket)
      send_tds(socket, 0x04, int_colmetadata('ok') + int_row(99) + done_token(status: 0x10, row_count: 1))

      # Query 3: 3 rows — detect stops on row 1 with more rows pending.
      read_tds(socket)
      send_tds(socket, 0x04, int_colmetadata('id') + int_row(1) + int_row(2) + int_row(3) + done_token(status: 0x10, row_count: 3))

      # Client calls cancel() -> sends ATTENTION (0x06); reply with DONE_ATTN.
      attn_type, = read_tds(socket)
      raise "expected ATTENTION (0x06), got #{attn_type}" unless attn_type == 0x06

      send_tds(socket, 0x04, done_token(status: 0x20, row_count: 0))

      # Query 4: after canceling query 3, next query succeeds.
      read_tds(socket)
      send_tds(socket, 0x04, int_colmetadata('ok') + int_row(77) + done_token(status: 0x10, row_count: 1))
    end

    client = PureTds::Client.new(host: '127.0.0.1', port: port, username: 'u', password: 'p', encrypt: false)

    # 1-row result: sqlsent? is true right after detect, yet next execute drains trailers.
    found_single = client.execute('EXEC sp_helpindex_like').detect { |row| row['id'] == 1 }
    assert_equal({ 'id' => 1 }, found_single)
    assert client.sqlsent?
    assert_equal [{ 'ok' => 99 }], client.execute('SELECT 99 AS ok').each
    refute client.sqlsent?

    # Multi-row result: detect leaves rows pending so next execute raises 20019.
    pending_result = client.execute('SELECT id FROM three_rows')
    found_multi = pending_result.detect { |row| row['id'] == 1 }
    assert_equal({ 'id' => 1 }, found_multi)
    assert client.sqlsent?
    err = assert_raises(PureTds::Error) { client.execute('SELECT 77 AS ok') }
    assert_equal 20_019, err.db_error_number
    assert pending_result.cancel
    refute client.sqlsent?
    assert_equal [{ 'ok' => 77 }], client.execute('SELECT 77 AS ok').each

    client.close
  ensure
    server&.close
    thread&.join(2)
  end

  def test_pure_tds_gem_paths
    expected_root = File.expand_path('..', __dir__)
    assert_equal expected_root, PureTds::Gem.root_path
    assert_equal File.join(expected_root, 'ports'), PureTds::Gem.ports_root_path
    assert_empty PureTds::Gem.ports_bin_and_lib_paths
  end

  def test_strict_allowlist_rejections_for_options_and_phase_tokens
    assert_raises(ArgumentError) do
      PureTds::Client.new(host: '127.0.0.1', port: 1433, username: 'u', password: 'p', encrypt: :maybe)
    end
    assert_raises(ArgumentError) do
      PureTds::Client.new(host: '127.0.0.1', port: 1433, username: 'u', password: 'p', packet_size: 100)
    end

    # Reject unknown PRELOGIN option token.
    bad_prelogin = [0x09, 6, 1, 0xFF, 0].pack('CnnCC')
    assert_raises(PureTds::ProtocolError) { PureTds::Prelogin.parse(bad_prelogin) }

    # Reject encrypt: false when server returns unknown/omitted ENCRYPTION.
    port1, server1, thread1 = with_server do |socket|
      read_tds(socket)
      raw_prelogin = PureTds::Prelogin.build(encryption: PureTds::Prelogin::ENCRYPT_NOT_SUP)
      enc_offset = raw_prelogin.unpack1('n', offset: 6)
      raw_prelogin.setbyte(enc_offset, 0x04)
      send_tds(socket, 0x04, raw_prelogin)
    end
    assert_raises(PureTds::ProtocolError) do
      PureTds::Client.new(host: '127.0.0.1', port: port1, username: 'u', password: 'p', encrypt: false)
    end
    server1.close
    thread1.join(2)

    # Reject :row token during LOGIN7 response.
    port2, server2, thread2 = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, prelogin_response)
      read_tds(socket)
      send_tds(socket, 0x04, [0xD1].pack('C') + done_token)
    end
    assert_raises(PureTds::ProtocolError) do
      PureTds::Client.new(host: '127.0.0.1', port: port2, username: 'u', password: 'p', encrypt: false)
    end
    server2.close
    thread2.join(2)

    # Reject LOGIN7 completion without LOGINACK.
    port3, server3, thread3 = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, prelogin_response)
      read_tds(socket)
      send_tds(socket, 0x04, done_token)
    end
    assert_raises(PureTds::ProtocolError) do
      PureTds::Client.new(host: '127.0.0.1', port: port3, username: 'u', password: 'p', encrypt: false)
    end
    server3.close
    thread3.join(2)

    # Reject :loginack token inside a tabular query response.
    port4, server4, thread4 = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, prelogin_response)
      read_tds(socket)
      send_tds(socket, 0x04, loginack_token + done_token)
      read_tds(socket)
      send_tds(socket, 0x04, loginack_token + done_token)
    end
    client4 = PureTds::Client.new(host: '127.0.0.1', port: port4, username: 'u', password: 'p', encrypt: false)
    result4 = client4.execute('SELECT 1')
    assert_raises(ArgumentError) { result4.each(as: :bogus) }
    assert_raises(ArgumentError) { result4.each(typo: true) }
    assert_raises(PureTds::ProtocolError) { result4.each }
    client4.close
    server4.close
    thread4.join(2)

    # Corrupt trailer token in try_finish_trailing_tokens! raises ProtocolError instead of 20019.
    port5, server5, thread5 = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, prelogin_response)
      read_tds(socket)
      send_tds(socket, 0x04, loginack_token + done_token)
      read_tds(socket)
      send_tds(socket, 0x04, int_colmetadata('id') + int_row(1) + [0x77].pack('C'))
    end
    client5 = PureTds::Client.new(host: '127.0.0.1', port: port5, username: 'u', password: 'p', encrypt: false)
    assert_equal({ 'id' => 1 }, client5.execute('SELECT 1 AS id').detect { |row| row['id'] == 1 })
    assert_raises(PureTds::ProtocolError) { client5.execute('SELECT 2 AS id') }
    refute client5.active?
    server5.close
    thread5.join(2)
  end

  def test_login_preserves_specific_error_over_generic_18456
    port1, server1, thread1 = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, prelogin_response)
      read_tds(socket)
      payload =
        info_or_error_token(
          0xAA,
          number: 4060,
          state: 1,
          severity: 11,
          message: 'Cannot open database "missing_db" requested by the login. The login failed.',
        ) +
        info_or_error_token(
          0xAA,
          number: 18_456,
          state: 1,
          severity: 14,
          message: "Login failed for user 'u'.",
        ) +
        done_token(status: 0x02)
      send_tds(socket, 0x04, payload)
    end
    error1 = assert_raises(PureTds::Error) do
      PureTds::Client.new(host: '127.0.0.1', port: port1, username: 'u', password: 'p', database: 'missing_db', encrypt: false)
    end
    assert_equal 4060, error1.db_error_number
    assert_equal 11, error1.severity
    assert_match(/Cannot open database "missing_db"/, error1.message)
    server1.close
    thread1.join(2)

    port2, server2, thread2 = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, prelogin_response)
      read_tds(socket)
      payload =
        info_or_error_token(
          0xAA,
          number: 18_456,
          state: 1,
          severity: 14,
          message: "Login failed for user 'u'.",
        ) +
        done_token(status: 0x02)
      send_tds(socket, 0x04, payload)
    end
    error2 = assert_raises(PureTds::Error) do
      PureTds::Client.new(host: '127.0.0.1', port: port2, username: 'u', password: 'wrong', encrypt: false)
    end
    assert_equal 18_456, error2.db_error_number
    assert_equal 14, error2.severity
    assert_match(/Login failed for user 'u'/, error2.message)
    server2.close
    thread2.join(2)
  end

  def test_result_insert_returns_identity_when_cache_rows_is_false
    port, server, thread = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, prelogin_response)
      read_tds(socket)
      send_tds(socket, 0x04, loginack_token + done_token)
      read_tds(socket)
      send_tds(socket, 0x04, done_token(status: 0x10, row_count: 1))
      read_tds(socket)
      send_tds(socket, 0x04, int_colmetadata('Ident') + int_row(42) + done_token(status: 0x10, row_count: 1))
    end
    client = PureTds::Client.new(host: '127.0.0.1', port: port, username: 'u', password: 'p', encrypt: false)
    client.query_options[:cache_rows] = false
    assert_equal 42, client.execute('INSERT INTO t VALUES (1)').insert
    client.close
    server.close
    thread.join(2)
  end
end
