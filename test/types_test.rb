# frozen_string_literal: true

require_relative 'test_helper'

class TypesTest < Minitest::Test
  def read_value(column_metadata, bytes, timezone: :utc, client_encoding: Encoding::UTF_8)
    PureTds::Types.read_value(
      BinaryPacketReader.new(bytes),
      column_metadata,
      timezone: timezone,
      client_encoding: client_encoding,
    )
  end

  def column(type_id, **attrs)
    PureTds::Types::ColumnMetadata.new(type_id: type_id, **attrs)
  end

  def test_intn_unsigned_tinyint_and_signed_sizes
    col = column(PureTds::Types::TYPE_INTN)
    assert_nil read_value(col, [0].pack('C'))
    assert_equal 255, read_value(col, [1, 255].pack('CC'))
    assert_equal 0, read_value(col, [1, 0].pack('CC'))
    assert_equal(-32_768, read_value(col, [2, -32_768].pack('Cs<')))
    assert_equal(-2_147_483_648, read_value(col, [4, -2_147_483_648].pack('Cl<')))
    assert_equal(-9_223_372_036_854_775_807, read_value(col, [8, -9_223_372_036_854_775_807].pack('Cq<')))
  end

  def test_money8_middle_endian_signed_bounds
    col = column(PureTds::Types::TYPE_MONEY)
    max_scaled = 9_223_372_036_854_775_807
    min_scaled = -9_223_372_036_854_775_808
    neg_one = -10_000

    encode_money8 = lambda do |scaled|
      high = (scaled >> 32)
      low = scaled & 0xFFFF_FFFF
      [high, low].pack('l<V')
    end

    assert_equal BigDecimal('922337203685477.5807'), read_value(col, encode_money8.call(max_scaled))
    assert_equal BigDecimal('-922337203685477.5808'), read_value(col, encode_money8.call(min_scaled))
    assert_equal BigDecimal('-1.0000'), read_value(col, encode_money8.call(neg_one))
  end

  def test_decimal_38_digits_positive_and_negative
    col = column(PureTds::Types::TYPE_DECIMALN, precision: 38, scale: 10)
    magnitude = 123_456_789_012_345_678_901_234_567_890_123_456_78
    raw_bytes = [1] # positive
    16.times { |shift| raw_bytes << ((magnitude >> (8 * shift)) & 0xFF) }
    payload = [raw_bytes.length].pack('C') + raw_bytes.pack('C*')
    assert_equal BigDecimal('1234567890123456789012345678.9012345678'), read_value(col, payload)

    raw_bytes[0] = 0 # negative
    neg_payload = [raw_bytes.length].pack('C') + raw_bytes.pack('C*')
    assert_equal BigDecimal('-1234567890123456789012345678.9012345678'), read_value(col, neg_payload)
  end

  def test_guid_mixed_endian_order
    col = column(PureTds::Types::TYPE_GUID)
    bytes = [0x33221100, 0x5544, 0x7766].pack('Vvv') + [0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF].pack('C8')
    payload = [16].pack('C') + bytes
    assert_equal '33221100-5544-7766-8899-AABBCCDDEEFF', read_value(col, payload)
  end

  def test_proleptic_gregorian_dates_including_1582_gap
    col = column(PureTds::Types::TYPE_DATEN)
    encode_days = ->(days) { [3, days & 0xFF, (days >> 8) & 0xFF, (days >> 16) & 0xFF].pack('CCCC') }

    assert_equal Date.new(1, 1, 1, Date::GREGORIAN), read_value(col, encode_days.call(0))
    gap_date = Date.new(1582, 10, 4, Date::GREGORIAN)
    days_to_gap = gap_date.jd - Date.new(1, 1, 1, Date::GREGORIAN).jd
    decoded_gap = read_value(col, encode_days.call(days_to_gap))
    assert_equal 1582, decoded_gap.year
    assert_equal 10, decoded_gap.month
    assert_equal 4, decoded_gap.day

    max_days = Date.new(9999, 12, 31, Date::GREGORIAN).jd - Date.new(1, 1, 1, Date::GREGORIAN).jd
    decoded_max = read_value(col, encode_days.call(max_days))
    assert_equal 9999, decoded_max.year
    assert_equal 12, decoded_max.month
    assert_equal 31, decoded_max.day
  end

  def test_time_and_datetimeoffset_exact_100ns_precision
    time_col = column(PureTds::Types::TYPE_TIMEN, scale: 7)
    # 04:20:00.2883215 in 100ns ticks
    ticks = (((4 * 3600) + (20 * 60)) * 10_000_000) + 2_883_215
    time_bytes = 5.times.map { |i| (ticks >> (8 * i)) & 0xFF }.pack('C5')
    decoded_time = read_value(time_col, [5].pack('C') + time_bytes, timezone: :utc)
    assert_equal 1900, decoded_time.year
    assert_equal 288_321_500, decoded_time.nsec

    offset_col = column(PureTds::Types::TYPE_DATETIMEOFFSETN, scale: 7)
    # 1984-01-24T04:20:59.1234567-08:00 stored on wire as UTC 1984-01-24T12:20:59.1234567
    utc_ticks = (((12 * 3600) + (20 * 60) + 59) * 10_000_000) + 1_234_567
    utc_time_bytes = 5.times.map { |i| (utc_ticks >> (8 * i)) & 0xFF }.pack('C5')
    days = Date.new(1984, 1, 24, Date::GREGORIAN).jd - Date.new(1, 1, 1, Date::GREGORIAN).jd
    date_bytes = [days & 0xFF, (days >> 8) & 0xFF, (days >> 16) & 0xFF].pack('CCC')
    offset_bytes = [-480].pack('s<')
    decoded_offset = read_value(offset_col, [10].pack('C') + utc_time_bytes + date_bytes + offset_bytes, timezone: :local)
    assert_equal 1984, decoded_offset.year
    assert_equal 4, decoded_offset.hour
    assert_equal 20, decoded_offset.min
    assert_equal 59, decoded_offset.sec
    assert_equal 123_456_700, decoded_offset.nsec
    assert_equal(-28_800, decoded_offset.utc_offset)
  end

  def test_multi_chunk_plp_split_utf16_surrogate_pair
    col = column(PureTds::Types::TYPE_NVARCHAR, max_length: 0xFFFF, is_plp: true, encoding: Encoding::UTF_16LE)
    emoji = '🚀🎉'.encode(Encoding::UTF_16LE).b
    # Split right inside the first surrogate pair (byte 2 of 4).
    chunk1 = emoji.byteslice(0, 3)
    chunk2 = emoji.byteslice(3, emoji.bytesize - 3)
    payload = [PureTds::Types::PLP_UNKNOWN_LENGTH].pack('Q<') +
              [chunk1.bytesize].pack('V') + chunk1 +
              [chunk2.bytesize].pack('V') + chunk2 +
              [0].pack('V')
    assert_equal '🚀🎉', read_value(col, payload)
  end

  def test_nbcrow_null_bitmap
    columns = Array.new(10) { |i| column(PureTds::Types::TYPE_INT4, name: "c#{i}") }
    # Only columns 1 and 9 are non-null; bitmap bits 1 and 9 are 0, others are 1.
    bitmap = 0b1111_1101
    bitmap2 = 0b1111_1101
    payload = [bitmap, bitmap2, 111, 999].pack('CC l< l<')
    token_stream = PureTds::TokenStream.new(BinaryPacketReader.new(payload))
    row = token_stream.read_nbcrow_values(columns, timezone: :utc, client_encoding: Encoding::UTF_8)
    assert_equal [nil, 111, nil, nil, nil, nil, nil, nil, nil, 999], row
  end

  def test_sql_variant_int_and_nvarchar
    col = column(PureTds::Types::TYPE_SSVARIANT, max_length: 8000)
    int_variant = [PureTds::Types::TYPE_INT4, 0, 42].pack('CCl<')
    assert_equal 42, read_value(col, [int_variant.bytesize].pack('V') + int_variant)

    str_bytes = 'hello'.encode(Encoding::UTF_16LE).b
    props = [0x0409, 0, 100].pack('VCv')
    str_variant = [PureTds::Types::TYPE_NVARCHAR, props.bytesize].pack('CC') + props + str_bytes
    assert_equal 'hello', read_value(col, [str_variant.bytesize].pack('V') + str_variant)
  end

  def test_legacy_text_ntext_image_null_and_value
    text_col = column(PureTds::Types::TYPE_TEXT, encoding: Encoding::WINDOWS_1252)
    assert_nil read_value(text_col, [0].pack('C'))

    textptr = '1234567890123456'.b
    timestamp = '87654321'.b
    data = 'hello'.b
    payload = [textptr.bytesize].pack('C') + textptr + timestamp + [data.bytesize].pack('V') + data
    assert_equal 'hello', read_value(text_col, payload)

    null_data_payload = [textptr.bytesize].pack('C') + textptr + timestamp + [0xFFFF_FFFF].pack('V')
    assert_nil read_value(text_col, null_data_payload)
  end

  def test_login7_structure_and_password_obfuscation
    bytes = PureTds::Login7.build(
      host: 'db.example.com',
      username: 'sa',
      password: 'Secret!',
      database: 'mydb',
    )
    total_length, tds_version = bytes.unpack('VV')
    assert_equal bytes.bytesize, total_length
    assert_equal PureTds::Login7::TDS_VERSION_74, tds_version

    # Verify password round-trips when de-obfuscated.
    ib_password, cch_password = bytes.byteslice(44, 4).unpack('vv')
    obfuscated = bytes.byteslice(ib_password, cch_password * 2)
    plain_utf16 = obfuscated.bytes.map { |b| x = b ^ 0xA5; ((x << 4) | (x >> 4)) & 0xFF }.pack('C*')
    assert_equal 'Secret!', plain_utf16.force_encoding(Encoding::UTF_16LE).encode(Encoding::UTF_8)
  end

  def test_login7_fedauth_extension
    bytes = PureTds::Login7.build(
      host: 'srv.database.windows.net',
      database: 'mydb',
      access_token: 'eyJ.fake.token',
    )
    option_flags_3 = bytes.getbyte(27)
    assert_equal 0x10, option_flags_3 & 0x10
    ib_ext, cb_ext = bytes.byteslice(56, 4).unpack('vv')
    assert_equal 4, cb_ext
    feature_offset = bytes.byteslice(ib_ext, 4).unpack1('V')
    assert_equal PureTds::Login7::FEATURE_FEDAUTH, bytes.getbyte(feature_offset)
  end

  def test_zero_float_reuses_constant_object
    col = column(PureTds::Types::TYPE_FLT8)
    first = read_value(col, [0.0].pack('E'))
    second = read_value(col, [0.0].pack('E'))
    assert_equal 0.0, first
    assert_equal first.object_id, second.object_id
  end

  def test_invalid_string_bytes_and_sub_lengths_raise_protocol_error
    utf8_col = column(PureTds::Types::TYPE_BIGVARCHR, max_length: 10, encoding: Encoding::UTF_8)
    assert_raises(PureTds::ProtocolError) do
      read_value(utf8_col, [2].pack('v') + "\xFF\xFE".b)
    end

    nvarchar_col = column(PureTds::Types::TYPE_NVARCHAR, max_length: 10, encoding: Encoding::UTF_16LE)
    assert_raises(PureTds::ProtocolError) do
      read_value(nvarchar_col, [3].pack('v') + "ab\x00".b)
    end

    # Invalid lone UTF-16LE high surrogate.
    assert_raises(PureTds::ProtocolError) do
      read_value(nvarchar_col, [2].pack('v') + "\x00\xD8".b)
    end

    # Invalid DECIMAL sign byte (2 instead of 0/1).
    dec_col = column(PureTds::Types::TYPE_DECIMALN, max_length: 5, precision: 9, scale: 2)
    assert_raises(PureTds::ProtocolError) do
      read_value(dec_col, [5, 2, 1, 0, 0, 0].pack('CCCCCC'))
    end

    # Invalid TIME length (4 bytes for scale 2, which requires 3).
    time_col = column(PureTds::Types::TYPE_TIMEN, scale: 2)
    assert_raises(PureTds::ProtocolError) do
      read_value(time_col, [4, 0, 0, 0, 0].pack('CCCCC'))
    end

    # Invalid DATETIMEOFFSET offset (+15:00 = 900 > 840).
    dto_col = column(PureTds::Types::TYPE_DATETIMEOFFSETN, scale: 0)
    assert_raises(PureTds::ProtocolError) do
      read_value(dto_col, [8, 0, 0, 0, 0, 0, 0].pack('CCCCCCC') + [900].pack('s<'))
    end

    # Invalid SQL_VARIANT property length for INT4 (1 instead of 0).
    variant_col = column(PureTds::Types::TYPE_SSVARIANT, max_length: 8000)
    bad_variant = [PureTds::Types::TYPE_INT4, 1, 0, 42].pack('CCCl<')
    assert_raises(PureTds::ProtocolError) do
      read_value(variant_col, [bad_variant.bytesize].pack('V') + bad_variant)
    end

    # Invalid timezone option raises ArgumentError.
    assert_raises(ArgumentError) do
      read_value(column(PureTds::Types::TYPE_DATETIME), [0, 0].pack('l<V'), timezone: :bogus)
    end
  end
end
