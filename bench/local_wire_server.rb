# frozen_string_literal: true

require 'socket'

# Standalone TDS loopback wire server for fair cross-process benchmarking
# (avoids Ruby GVL deadlock with tiny_tds's blocking C connect/read calls and
# isolates server CPU/GC from the benchmarked client).
class LocalWireServer
  def initialize(port = 0)
    @narrow_count = Integer(ENV.fetch('BENCH_NARROW_COUNT', '50000'))
    @wide_count = Integer(ENV.fetch('BENCH_WIDE_COUNT', '20000'))
    @plp_chars = Integer(ENV.fetch('BENCH_PLP_CHARS', '1048576'))

    @prelogin_pkts = build_prelogin_response_packets
    @loginack_pkts = build_loginack_packets
    @narrow_pkts = build_narrow_payload(@narrow_count)
    @wide_pkts = build_wide_payload(@wide_count)
    @plp_pkts = build_plp_payload(@plp_chars)
    @empty_done_pkts = build_tds_packets(0x04, [0xFD, 0, 0, 0].pack('CvvQ<'))

    @server = TCPServer.new('127.0.0.1', port)
  end

  def run
    $stdout.sync = true
    puts "READY:#{@server.addr[1]}"

    loop do
      socket = @server.accept
      Thread.new(socket) { |conn| handle_client(conn) }
    end
  end

  private

  def handle_client(socket)
    socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
    read_tds_message(socket)
    socket.write(@prelogin_pkts)
    read_tds_message(socket)
    socket.write(@loginack_pkts)
    while (msg = read_tds_message(socket))
      # Both pure_tds (22-byte ALL_HEADERS) and FreeTDS/tiny_tds may include or omit ALL_HEADERS.
      raw = msg[1]
      sql_bytes =
        if raw.bytesize >= 22 && raw.unpack1('V', offset: 0) == 22 && raw.unpack1('v', offset: 8) == 2
          raw.byteslice(22, raw.bytesize - 22)
        else
          raw
        end
      sql = sql_bytes.to_s.force_encoding(Encoding::UTF_16LE).encode(Encoding::UTF_8, invalid: :replace, undef: :replace)
      case sql
      when /NARROW/
        socket.write(@narrow_pkts)
      when /WIDE/
        socket.write(@wide_pkts)
      when /PLP/
        socket.write(@plp_pkts)
      else
        socket.write(@empty_done_pkts)
      end
    end
  rescue EOFError, IOError, Errno::ECONNRESET, Errno::EPIPE
    nil
  ensure
    socket.close unless socket.closed?
  end

  def build_tds_packets(packet_type, payload, packet_size: 4096)
    max_payload = packet_size - 8
    offset = 0
    packet_id = 1
    remaining = payload.bytesize
    output = String.new(encoding: Encoding::BINARY)
    while remaining > 0
      chunk = remaining > max_payload ? max_payload : remaining
      remaining -= chunk
      status = remaining.zero? ? 0x01 : 0x00
      output << [packet_type, status, chunk + 8, 0, packet_id, 0].pack('CCnnCC')
      output << payload.byteslice(offset, chunk)
      offset += chunk
      packet_id = (packet_id % 255) + 1
    end
    output
  end

  def read_tds_message(socket)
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

  def build_prelogin_response_packets
    options = [
      [0x00, [16, 0, 0, 0, 0].pack('CCCCn')],
      [0x01, [0x02].pack('C')], # ENCRYPT_NOT_SUP
    ]
    header_len = options.length * 5 + 1
    header = String.new(encoding: Encoding::BINARY)
    data = String.new(encoding: Encoding::BINARY)
    offset = header_len
    options.each do |tok, val|
      header << [tok, offset, val.bytesize].pack('Cnn')
      data << val
      offset += val.bytesize
    end
    header << [0xFF].pack('C') << data
    build_tds_packets(0x04, header)
  end

  def build_loginack_packets
    name = 'SQL Server'.encode(Encoding::UTF_16LE).b
    body = [1, 0x7400_0004, name.bytesize / 2].pack('CNC') + name + [16, 0, 1000, 0].pack('CCCC')
    loginack = [0xAD, body.bytesize].pack('Cv') + body
    done = [0xFD, 0, 0, 0].pack('CvvQ<')
    build_tds_packets(0x04, loginack + done)
  end

  def build_narrow_payload(row_count)
    collation = [0x0409, 0].pack('VC')
    meta = [0x81, 3].pack('Cv')
    [
      ['id', 0x38, nil],
      ['name', 0xE7, 64],
      ['flag', 0x32, nil],
    ].each do |col_name, type_id, max_len|
      name_utf16 = col_name.encode(Encoding::UTF_16LE).b
      meta << [0, 0x09, type_id].pack('VvC')
      meta << [max_len].pack('v') << collation if max_len
      meta << [name_utf16.bytesize / 2].pack('C') << name_utf16
    end

    payload = meta
    sample_name = 'benchmark_user_001'.encode(Encoding::UTF_16LE).b
    row_bytes = [0xD1, 0, sample_name.bytesize].pack('Cl<v') + sample_name + [1].pack('C')
    row_count.times do |i|
      row = row_bytes.dup
      row[1, 4] = [i].pack('l<')
      payload << row
    end
    payload << [0xFD, 0x10, 0, row_count].pack('CvvQ<')
    build_tds_packets(0x04, payload)
  end

  def build_wide_payload(row_count)
    collation = [0x0409, 0].pack('VC')
    columns = [
      ['c_int', 0x38, ''.b],
      ['c_big', 0x7F, ''.b],
      ['c_flt', 0x3E, ''.b],
      ['c_dec', 0x6A, [9, 18, 4].pack('CCC')],
      ['c_mny', 0x3C, ''.b],
      ['c_dat', 0x28, ''.b],
      ['c_dt2', 0x2A, [7].pack('C')],
      ['c_dto', 0x2B, [7].pack('C')],
      ['c_uid', 0x24, [16].pack('C')],
      ['c_nvr', 0xE7, [128].pack('v') + collation],
      ['c_vcr', 0xA7, [64].pack('v') + collation],
      ['c_bin', 0xA5, [32].pack('v')],
    ]

    meta = [0x81, columns.length].pack('Cv')
    columns.each do |col_name, type_id, extra|
      name_utf16 = col_name.encode(Encoding::UTF_16LE).b
      meta << [0, 0x09, type_id].pack('VvC') << extra << [name_utf16.bytesize / 2].pack('C') << name_utf16
    end

    dec_bytes = [9, 1, 0x0F, 0x27, 0, 0, 0, 0, 0, 0].pack('CCCCCCCCCC')
    money_bytes = [0, 123_456_000].pack('l<V')
    date_bytes = [3, 0x4E, 0x5A, 0x0B].pack('CCCC')
    dt2_bytes = [8, 0x00, 0x40, 0x9F, 0xC1, 0x01, 0x4E, 0x5A, 0x0B].pack('C*')
    dto_bytes = [10, 0x00, 0x40, 0x9F, 0xC1, 0x01, 0x4E, 0x5A, 0x0B, 0xD4, 0xFE].pack('C*')
    guid_bytes = [16].pack('C') + [0x33221100, 0x5544, 0x7766].pack('Vvv') + "\x88\x99\xAA\xBB\xCC\xDD\xEE\xFF".b
    nvr_raw = 'mixed_wide_unicode_value_🚀'.encode(Encoding::UTF_16LE).b
    nvr_bytes = [nvr_raw.bytesize].pack('v') + nvr_raw
    vcr_raw = 'mixed_ascii_value_123456'.b
    vcr_bytes = [vcr_raw.bytesize].pack('v') + vcr_raw
    bin_raw = ("\xAB" * 16).b
    bin_bytes = [bin_raw.bytesize].pack('v') + bin_raw

    row_template = [0xD1, 0, 123_456_789_012, 3.1415926535].pack('Cl<q<E') +
                   dec_bytes + money_bytes + date_bytes + dt2_bytes + dto_bytes +
                   guid_bytes + nvr_bytes + vcr_bytes + bin_bytes

    payload = meta
    row_count.times do |i|
      row = row_template.dup
      row[1, 4] = [i].pack('l<')
      payload << row
    end
    payload << [0xFD, 0x10, 0, row_count].pack('CvvQ<')
    build_tds_packets(0x04, payload)
  end

  def build_plp_payload(chars_count)
    collation = [0x0409, 0].pack('VC')
    name_utf16 = 'big'.encode(Encoding::UTF_16LE).b
    meta = [0x81, 1, 0, 0x09, 0xE7, 0xFFFF].pack('CvVvCv') + collation + [name_utf16.bytesize / 2].pack('C') + name_utf16
    body = ('X' * chars_count).encode(Encoding::UTF_16LE).b
    plp = [body.bytesize, body.bytesize].pack('Q<V') + body + [0].pack('V')
    payload = meta + [0xD1].pack('C') + plp + [0xFD, 0x10, 0, 1].pack('CvvQ<')
    build_tds_packets(0x04, payload)
  end
end

LocalWireServer.new.run
