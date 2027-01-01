# frozen_string_literal: true

require 'socket'
require_relative 'test_helper'

# Regression tests for real-world FreeTDS / tiny_tds memory-corruption and
# segfault vulnerabilities exercised over real loopback TCP sockets.
class FreetdsSegfaultRegressionTest < Minitest::Test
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
    payload = PureTds::Prelogin.build(encryption: PureTds::Prelogin::ENCRYPT_NOT_SUP)
    encryption_offset = payload.unpack1('n', offset: 6)
    payload.setbyte(encryption_offset, encryption)
    payload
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

  # FreeTDS 1.5.19 overflows 32-bit TDS_UINT in tds_alloc_row() when the sum
  # of declared column widths exceeds 4 GiB.
  def test_tds_alloc_row_image_columns_wrapping_32bit_row_size_to_zero
    port, server, thread = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, prelogin_response)
      read_tds(socket)
      send_tds(socket, 0x04, loginack_token + done_token)
      read_tds(socket)

      metadata = [0x81, 2].pack('Cv')
      row = [0xD1].pack('C')
      %w[img_a img_b].each_with_index do |col_name, index|
        name_utf16 = col_name.encode(Encoding::UTF_16LE).b
        # IMAGE max_length = 0x80000000 twice wraps uint32_t to 0x00000000.
        metadata << [0, 0x09, PureTds::Types::TYPE_IMAGE, 0x8000_0000, 0].pack('VvCVC')
        metadata << [name_utf16.bytesize / 2].pack('C') << name_utf16
        data = "payload_#{index}".b
        row << [16].pack('C') << ('P' * 16).b << ('T' * 8).b << [data.bytesize].pack('V') << data
      end

      send_tds(socket, 0x04, metadata + row + done_token(status: 0x10, row_count: 1))
    end

    client = PureTds::Client.new(host: '127.0.0.1', port: port, username: 'u', password: 'p', encrypt: false)
    rows = client.execute('SELECT img_a, img_b FROM wrap').each
    assert_equal [{ 'img_a' => 'payload_0'.b, 'img_b' => 'payload_1'.b }], rows
    client.close
  ensure
    server&.close
    thread&.join(2)
  end

  def test_tds_alloc_row_wide_bigchar_columns_exceeding_4gb_logical_width
    port, server, thread = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, prelogin_response)
      read_tds(socket)
      send_tds(socket, 0x04, loginack_token + done_token)
      read_tds(socket)

      column_count = 1_100
      metadata = [0x81, column_count].pack('Cv')
      row = [0xD1].pack('C')
      collation = [0x0409, 0].pack('VC')
      column_count.times do |index|
        name_utf16 = "c#{index}".encode(Encoding::UTF_16LE).b
        metadata << [0, 0x09, PureTds::Types::TYPE_BIGCHAR, 8000].pack('VvCv') << collation
        metadata << [name_utf16.bytesize / 2].pack('C') << name_utf16
        if index == 0 || index == column_count - 1
          row << [2].pack('v') << 'hi'.b
        else
          row << [0xFFFF].pack('v')
        end
      end

      send_tds(socket, 0x04, metadata + row + done_token(status: 0x10, row_count: 1))
    end

    client = PureTds::Client.new(host: '127.0.0.1', port: port, username: 'u', password: 'p', encrypt: false)
    rows = client.execute('SELECT * FROM bigchar_wide').each
    assert_equal 'hi', rows[0]['c0']
    assert_equal 'hi', rows[0]['c1099']
    assert_nil rows[0]['c512']
    client.close
  ensure
    server&.close
    thread&.join(2)
  end

  # FreeTDS tds_process_row() OOB write when a row value length exceeds the
  # column's declared max_length in COLMETADATA.
  def test_tds_process_row_oversized_row_value_lengths_rejected
    cases = [
      ['VARCHAR(8)', PureTds::Types::TYPE_BIGVARCHR, 8, [0x0409, 0].pack('VC'), [12].pack('v') + ('A' * 12).b],
      ['NVARCHAR(10)', PureTds::Types::TYPE_NVARCHAR, 10, [0x0409, 0].pack('VC'), [14].pack('v') + ('A' * 14).b],
      ['VARBINARY(4)', PureTds::Types::TYPE_BIGVARBIN, 4, ''.b, [9].pack('v') + ("\x01" * 9).b],
      ['INTN(1)', PureTds::Types::TYPE_INTN, 1, ''.b, [4, 42].pack('Cl<')],
    ]

    cases.each do |label, type_id, max_length, extra_meta, row_value|
      port, server, thread = with_server do |socket|
        read_tds(socket)
        send_tds(socket, 0x04, prelogin_response)
        read_tds(socket)
        send_tds(socket, 0x04, loginack_token + done_token)
        read_tds(socket)

        name_utf16 = 'x'.encode(Encoding::UTF_16LE).b
        meta = [0x81, 1, 0, 0x09, type_id].pack('CvVvC')
        meta << (type_id == PureTds::Types::TYPE_INTN ? [max_length].pack('C') : [max_length].pack('v'))
        meta << extra_meta
        meta << [name_utf16.bytesize / 2].pack('C') << name_utf16
        send_tds(socket, 0x04, meta + [0xD1].pack('C') + row_value + done_token(status: 0x10, row_count: 1))
      end

      client = PureTds::Client.new(host: '127.0.0.1', port: port, username: 'u', password: 'p', encrypt: false)
      error = assert_raises(PureTds::ProtocolError, "Expected ProtocolError for #{label}") do
        client.execute('SELECT x').each
      end
      assert_match(/exceeds declared max_length/, error.message)
      refute client.active?
      server.close
      thread.join(2)
    end
  end

  # GHSA-6qc3-w694-frp6: split-packet RETURNVALUE (0xAC) parsing UAF.
  def test_ghsa_6qc3_w694_frp6_split_returnvalue_packets
    port, server, thread = with_server do |socket|
      read_tds(socket)
      send_tds(socket, 0x04, prelogin_response)
      read_tds(socket)
      send_tds(socket, 0x04, loginack_token + done_token)
      read_tds(socket)

      param_name = '@out'.encode(Encoding::UTF_16LE).b
      collation = [0x0409, 0].pack('VC')
      plp_text = 'split_return_value_🚀'.encode(Encoding::UTF_16LE).b
      ret_nvarchar = [0xAC, 0, param_name.bytesize / 2].pack('CvC') + param_name +
                     [0x01, 0, 0, PureTds::Types::TYPE_NVARCHAR, 0xFFFF].pack('CVvCv') +
                     collation +
                     [PureTds::Types::PLP_UNKNOWN_LENGTH, plp_text.bytesize].pack('Q<V') +
                     plp_text + [0].pack('V')

      ret_intn = [0xAC, 1, param_name.bytesize / 2].pack('CvC') + param_name +
                 [0x01, 0, 0, PureTds::Types::TYPE_INTN, 4, 4, 123_456].pack('CVvCCCl<')

      col_name = 'ok'.encode(Encoding::UTF_16LE).b
      meta = [0x81, 1, 0, 0x09, PureTds::Types::TYPE_INT4, col_name.bytesize / 2].pack('CvVvCC') + col_name
      row = [0xD1, 1].pack('Cl<')
      # Fragment aggressively into 13-byte TDS packets so tokens split mid-header.
      send_tds(socket, 0x04, ret_nvarchar + ret_intn + meta + row + done_token(status: 0x10, row_count: 1), packet_size: 21)
    end

    client = PureTds::Client.new(host: '127.0.0.1', port: port, username: 'u', password: 'p', encrypt: false)
    assert_equal [{ 'ok' => 1 }], client.execute('EXEC split_proc').each
    client.close
  ensure
    server&.close
    thread&.join(2)
  end

  # GHSA-rm75-mh42-v7pr: stack overflow on >255 nullable columns in NBCROW.
  def test_ghsa_rm75_mh42_v7pr_over_255_nullable_columns_nbcrow
    [1_024, 2_048].each do |column_count|
      non_null_indices = [0, 7, 8, 255, 256, column_count - 1]
      port, server, thread = with_server do |socket|
        read_tds(socket)
        send_tds(socket, 0x04, prelogin_response)
        read_tds(socket)
        send_tds(socket, 0x04, loginack_token + done_token)
        read_tds(socket)

        metadata = [0x81, column_count].pack('Cv')
        bitmap = Array.new((column_count + 7) / 8, 0xFF)
        row_values = String.new(encoding: Encoding::BINARY)
        column_count.times do |index|
          name_utf16 = "c#{index}".encode(Encoding::UTF_16LE).b
          metadata << [0, 0x09, PureTds::Types::TYPE_INT4, name_utf16.bytesize / 2].pack('VvCC') << name_utf16
          if non_null_indices.include?(index)
            bitmap[index >> 3] &= ~(1 << (index & 7))
            row_values << [index + 10].pack('l<')
          end
        end
        nbcrow = [0xD2].pack('C') + bitmap.pack('C*') + row_values
        send_tds(socket, 0x04, metadata + nbcrow + done_token(status: 0x10, row_count: 1))
      end

      client = PureTds::Client.new(host: '127.0.0.1', port: port, username: 'u', password: 'p', encrypt: false)
      rows = client.execute("SELECT * FROM wide_#{column_count}").each
      assert_equal 1, rows.length
      row = rows.first
      assert_equal column_count, row.length
      non_null_indices.each { |idx| assert_equal idx + 10, row["c#{idx}"] }
      assert_nil row['c1']
      assert_nil row['c254']
      assert_nil row['c257']
      client.close
      server.close
      thread.join(2)
    end
  end

  def test_allocation_bombs_rejected_quickly_without_large_allocations
    col_name = 'bomb'.encode(Encoding::UTF_16LE).b
    bombs = [
      [
        'PLP huge total length',
        [0x81, 1, 0, 0x09, PureTds::Types::TYPE_BIGVARBIN, 0xFFFF, col_name.bytesize / 2].pack('CvVvCvC') +
          col_name + [0xD1, 0xFFFF_FFFF_FFFF_FFFD].pack('CQ<'),
      ],
      [
        'PLP huge single chunk',
        [0x81, 1, 0, 0x09, PureTds::Types::TYPE_BIGVARBIN, 0xFFFF, col_name.bytesize / 2].pack('CvVvCvC') +
          col_name + [0xD1, PureTds::Types::PLP_UNKNOWN_LENGTH, 0x7FFF_FFFF].pack('CQ<V'),
      ],
      [
        'IMAGE 2 GiB length',
        [0x81, 1, 0, 0x09, PureTds::Types::TYPE_IMAGE, 0x7FFF_FFFF, 0, col_name.bytesize / 2].pack('VvCVCC') +
          col_name + [0xD1, 16].pack('CC') + ('P' * 16).b + ('T' * 8).b + [0x7FFF_FFFF].pack('V'),
      ],
      [
        'SQL_VARIANT 2 GiB length',
        [0x81, 1, 0, 0x09, PureTds::Types::TYPE_SSVARIANT, 8000, col_name.bytesize / 2].pack('VvCVC') +
          col_name + [0xD1, 0x7FFF_FFFF].pack('CV'),
      ],
      [
        'COLMETADATA > 30000 columns',
        [0x81, 35_000].pack('Cv'),
      ],
      [
        'FEATUREEXTACK 4 GiB length',
        [0xAE, 0x01, 0xFFFF_FFFF].pack('CCV'),
      ],
    ]

    bombs.each do |label, payload|
      port, server, thread = with_server do |socket|
        read_tds(socket)
        send_tds(socket, 0x04, prelogin_response)
        read_tds(socket)
        send_tds(socket, 0x04, loginack_token + done_token)
        read_tds(socket)
        send_tds(socket, 0x04, payload)
      end

      client = PureTds::Client.new(host: '127.0.0.1', port: port, username: 'u', password: 'p', encrypt: false)
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      assert_raises(PureTds::ProtocolError, "Expected ProtocolError for #{label}") do
        client.execute('SELECT bomb').each
      end
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
      assert_operator elapsed, :<, 1.0, "#{label} took too long (#{elapsed}s)"
      refute client.active?
      server.close
      thread.join(2)
    end
  end

  def test_prelogin_mitm_downgrade_sends_zero_credentials
    username = 'secret_user'
    password = 'secret_password'
    obfuscated_password = password.encode(Encoding::UTF_16LE).b.bytes.map do |byte|
      (((byte << 4) & 0xF0) | (byte >> 4)) ^ 0xA5
    end.pack('C*')
    token = 'secret_access_token'
    markers = [
      username.encode(Encoding::UTF_16LE).b,
      password.encode(Encoding::UTF_16LE).b,
      obfuscated_password,
      token.encode(Encoding::UTF_16LE).b,
    ]

    [
      PureTds::Prelogin::ENCRYPT_OFF,
      PureTds::Prelogin::ENCRYPT_NOT_SUP,
      0x20,
      0x81,
    ].each do |server_flag|
      received_after_prelogin = String.new(encoding: Encoding::BINARY)
      port, server, thread = with_server do |socket|
        read_tds(socket)
        send_tds(socket, 0x04, prelogin_response(encryption: server_flag))
        rest = socket.read
        received_after_prelogin << rest if rest
      end

      assert_raises(PureTds::ConnectionError) do
        PureTds::Client.new(
          host: '127.0.0.1',
          port: port,
          username: username,
          password: password,
          encrypt: true,
        )
      end
      assert_empty received_after_prelogin, "Client sent bytes after rejected ENCRYPTION=0x#{server_flag.to_s(16)}"
      markers.each do |marker|
        refute_includes received_after_prelogin, marker
      end
      server.close
      thread.join(2)
    end
  end
end
