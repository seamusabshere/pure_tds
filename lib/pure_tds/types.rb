# frozen_string_literal: true

require 'bigdecimal'
require 'date'
require_relative 'collation'

module PureTds
  # Decodes [MS-TDS] 2.2.5.4 / 2.2.5.5 column metadata (TYPE_INFO) and row values.
  module Types
    # Fixed-length data types
    TYPE_NULL = 0x1F
    TYPE_INT1 = 0x30
    TYPE_BIT = 0x32
    TYPE_INT2 = 0x34
    TYPE_INT4 = 0x38
    TYPE_DATETIM4 = 0x3A
    TYPE_FLT4 = 0x3B
    TYPE_MONEY = 0x3C
    TYPE_DATETIME = 0x3D
    TYPE_FLT8 = 0x3E
    TYPE_MONEY4 = 0x7A
    TYPE_INT8 = 0x7F

    # Variable-length data types (1-byte length prefix)
    TYPE_GUID = 0x24
    TYPE_INTN = 0x26
    TYPE_DATEN = 0x28
    TYPE_TIMEN = 0x29
    TYPE_DATETIME2N = 0x2A
    TYPE_DATETIMEOFFSETN = 0x2B
    TYPE_BITN = 0x68
    TYPE_DECIMALN = 0x6A
    TYPE_NUMERICN = 0x6C
    TYPE_FLTN = 0x6D
    TYPE_MONEYN = 0x6E
    TYPE_DATETIMN = 0x6F

    # Variable-length data types (2-byte length prefix or PLP when max_length == 0xFFFF)
    TYPE_BIGVARBIN = 0xA5
    TYPE_BIGVARCHR = 0xA7
    TYPE_BIGBINARY = 0xAD
    TYPE_BIGCHAR = 0xAF
    TYPE_NVARCHAR = 0xE7
    TYPE_NCHAR = 0xEF
    TYPE_XML = 0xF1
    TYPE_UDT = 0xF0
    TYPE_VECTOR = 0xF5
    VECTOR_HEADER_LENGTH = 8
    VECTOR_LAYOUT_FORMAT = 0xA9
    VECTOR_LAYOUT_VERSION = 0x01
    VECTOR_DIM_FLOAT32 = 0x00
    VECTOR_DIM_FLOAT16 = 0x01
    MAX_VECTOR_LENGTH = 8000

    # Legacy LOB types (textptr + 8-byte timestamp + 4-byte length)
    TYPE_IMAGE = 0x22
    TYPE_TEXT = 0x23
    TYPE_NTEXT = 0x63

    # Variant container
    TYPE_SSVARIANT = 0x62

    # Legacy 1-byte length types (rare on TDS 7.4+, still allowed in metadata)
    TYPE_CHAR = 0x2F
    TYPE_VARCHAR = 0x27
    TYPE_BINARY = 0x2D
    TYPE_VARBINARY = 0x25

    PLP_NULL = 0xFFFF_FFFF_FFFF_FFFF
    PLP_UNKNOWN_LENGTH = 0xFFFF_FFFF_FFFF_FFFE
    MAX_PLP_CHUNK_READ = 65_536
    # Bounds allocations from a hostile server declaring a huge single-chunk PLP length.
    MAX_ALLOWED_VALUE_BYTES = 256 * 1024 * 1024

    # Proleptic Gregorian Julian Day Number for 0001-01-01.
    JD_0001_01_01 = 1_721_426
    JD_1900_01_01 = 2_415_021
    SCALE_DIVISORS = (0..7).map { |scale| 10**scale }.freeze
    ZERO_FLOAT = 0.0
    ALLOWED_DECIMAL_BYTE_LENGTHS = [0, 5, 9, 13, 17].freeze
    ALLOWED_TIME_BYTE_LENGTHS = [0, 3, 4, 5].freeze
    ALLOWED_DATETIME2_BYTE_LENGTHS = [0, 6, 7, 8].freeze
    ALLOWED_DATETIMEOFFSET_BYTE_LENGTHS = [0, 8, 9, 10].freeze
    TIME_SCALE_LENGTHS = { 0 => 3, 1 => 3, 2 => 3, 3 => 4, 4 => 4, 5 => 5, 6 => 5, 7 => 5 }.freeze
    ALLOWED_TIMEZONES = %i[local utc].freeze

    ColumnMetadata = Struct.new(
      :name,
      :user_type,
      :flags,
      :type_id,
      :max_length,
      :precision,
      :scale,
      :collation,
      :encoding,
      :is_plp,
      :hidden,
      :vector_dimension_type,
      keyword_init: true,
    )

    module_function

    def read_type_info(packet_io)
      type_id = packet_io.read_byte
      max_length = nil
      precision = nil
      scale = nil
      collation = nil
      encoding = nil
      is_plp = false
      vector_dimension_type = nil

      case type_id
      when TYPE_NULL, TYPE_INT1, TYPE_BIT, TYPE_INT2, TYPE_INT4, TYPE_DATETIM4,
           TYPE_FLT4, TYPE_MONEY, TYPE_DATETIME, TYPE_FLT8, TYPE_MONEY4, TYPE_INT8,
           TYPE_DATEN
        nil
      when TYPE_GUID, TYPE_INTN, TYPE_BITN, TYPE_FLTN, TYPE_MONEYN, TYPE_DATETIMN,
           TYPE_CHAR, TYPE_VARCHAR, TYPE_BINARY, TYPE_VARBINARY
        max_length = packet_io.read_byte
      when TYPE_TIMEN, TYPE_DATETIME2N, TYPE_DATETIMEOFFSETN
        scale = packet_io.read_byte
        if scale > 7
          raise ProtocolError, "Invalid temporal scale #{scale} for type 0x#{type_id.to_s(16)}"
        end
      when TYPE_DECIMALN, TYPE_NUMERICN
        max_length = packet_io.read_byte
        precision = packet_io.read_byte
        scale = packet_io.read_byte
        unless ALLOWED_DECIMAL_BYTE_LENGTHS.include?(max_length)
          raise ProtocolError, "Invalid DECIMAL/NUMERIC max_length #{max_length}"
        end
        unless (1..38).cover?(precision)
          raise ProtocolError, "Invalid DECIMAL/NUMERIC precision #{precision}"
        end
        unless (0..precision).cover?(scale)
          raise ProtocolError, "Invalid DECIMAL/NUMERIC scale #{scale} for precision #{precision}"
        end
      when TYPE_BIGVARBIN, TYPE_BIGBINARY
        max_length = packet_io.read_uint16_le
        is_plp = (type_id == TYPE_BIGVARBIN && max_length == 0xFFFF)
      when TYPE_BIGVARCHR, TYPE_BIGCHAR
        max_length = packet_io.read_uint16_le
        collation = packet_io.read_bytes(5)
        encoding = Collation.encoding_for(collation)
        is_plp = (type_id == TYPE_BIGVARCHR && max_length == 0xFFFF)
      when TYPE_NVARCHAR, TYPE_NCHAR
        max_length = packet_io.read_uint16_le
        collation = packet_io.read_bytes(5)
        encoding = Encoding::UTF_16LE
        is_plp = (type_id == TYPE_NVARCHAR && max_length == 0xFFFF)
      when TYPE_TEXT
        max_length = packet_io.read_uint32_le
        collation = packet_io.read_bytes(5)
        encoding = Collation.encoding_for(collation)
        skip_table_name_parts(packet_io)
      when TYPE_NTEXT
        max_length = packet_io.read_uint32_le
        collation = packet_io.read_bytes(5)
        encoding = Encoding::UTF_16LE
        skip_table_name_parts(packet_io)
      when TYPE_IMAGE
        max_length = packet_io.read_uint32_le
        skip_table_name_parts(packet_io)
      when TYPE_XML
        schema_present = packet_io.read_byte
        if schema_present != 0
          packet_io.read_b_varchar # dbname
          packet_io.read_b_varchar # owning schema
          packet_io.read_us_varchar # xml schema collection
        end
        encoding = Encoding::UTF_16LE
        is_plp = true
      when TYPE_UDT
        max_length = packet_io.read_uint16_le
        packet_io.read_b_varchar # db_name
        packet_io.read_b_varchar # schema_name
        packet_io.read_b_varchar # type_name
        packet_io.read_us_varchar # assembly_qualified_name
        is_plp = true
      when TYPE_VECTOR
        max_length = packet_io.read_uint16_le
        vector_dimension_type = packet_io.read_byte
        element_bytes = vector_element_bytes(vector_dimension_type)
        data_length = max_length - VECTOR_HEADER_LENGTH
        if data_length <= 0 || max_length > MAX_VECTOR_LENGTH || (data_length % element_bytes) != 0
          raise ProtocolError, "Invalid VECTOR TYPE_INFO length #{max_length} for dimension type 0x#{vector_dimension_type.to_s(16)}"
        end
      when TYPE_SSVARIANT
        max_length = packet_io.read_uint32_le
      else
        raise ProtocolError, "Unsupported TDS column type 0x#{type_id.to_s(16)}"
      end

      ColumnMetadata.new(
        type_id: type_id,
        max_length: max_length,
        precision: precision,
        scale: scale,
        collation: collation,
        encoding: encoding,
        is_plp: is_plp,
        hidden: false,
        vector_dimension_type: vector_dimension_type,
      )
    end

    def skip_table_name_parts(packet_io)
      part_count = packet_io.read_byte
      part_count.times { packet_io.read_us_varchar }
    end

    def read_value(packet_io, column_metadata, timezone:, client_encoding:)
      case column_metadata.type_id
      when TYPE_NULL
        nil
      when TYPE_INT1
        packet_io.read_byte
      when TYPE_BIT
        packet_io.read_byte != 0
      when TYPE_INT2
        packet_io.read_int16_le
      when TYPE_INT4
        packet_io.read_int32_le
      when TYPE_INT8
        packet_io.read_int64_le
      when TYPE_FLT4
        value = packet_io.read_float32_le
        value == 0.0 && value.to_s == '0.0' ? ZERO_FLOAT : value
      when TYPE_FLT8
        value = packet_io.read_float64_le
        value == 0.0 && value.to_s == '0.0' ? ZERO_FLOAT : value
      when TYPE_MONEY
        decode_money8(packet_io.read_bytes(8))
      when TYPE_MONEY4
        decode_money4(packet_io.read_bytes(4))
      when TYPE_DATETIME
        decode_datetime8(packet_io.read_bytes(8), timezone)
      when TYPE_DATETIM4
        decode_datetime4(packet_io.read_bytes(4), timezone)
      when TYPE_INTN
        length = packet_io.read_byte
        check_max_length!(column_metadata, length)
        case length
        when 0 then nil
        when 1 then packet_io.read_byte # TINYINT is unsigned inside INTN.
        when 2 then packet_io.read_int16_le
        when 4 then packet_io.read_int32_le
        when 8 then packet_io.read_int64_le
        else raise ProtocolError, "Invalid INTN byte length #{length}"
        end
      when TYPE_BITN
        length = packet_io.read_byte
        check_max_length!(column_metadata, length)
        case length
        when 0 then nil
        when 1 then packet_io.read_byte != 0
        else raise ProtocolError, "Invalid BITN byte length #{length}"
        end
      when TYPE_FLTN
        length = packet_io.read_byte
        check_max_length!(column_metadata, length)
        case length
        when 0 then nil
        when 4
          value = packet_io.read_float32_le
          value == 0.0 && value.to_s == '0.0' ? ZERO_FLOAT : value
        when 8
          value = packet_io.read_float64_le
          value == 0.0 && value.to_s == '0.0' ? ZERO_FLOAT : value
        else raise ProtocolError, "Invalid FLTN byte length #{length}"
        end
      when TYPE_MONEYN
        length = packet_io.read_byte
        check_max_length!(column_metadata, length)
        case length
        when 0 then nil
        when 4 then decode_money4(packet_io.read_bytes(4))
        when 8 then decode_money8(packet_io.read_bytes(8))
        else raise ProtocolError, "Invalid MONEYN byte length #{length}"
        end
      when TYPE_DATETIMN
        length = packet_io.read_byte
        check_max_length!(column_metadata, length)
        case length
        when 0 then nil
        when 4 then decode_datetime4(packet_io.read_bytes(4), timezone)
        when 8 then decode_datetime8(packet_io.read_bytes(8), timezone)
        else raise ProtocolError, "Invalid DATETIMN byte length #{length}"
        end
      when TYPE_DECIMALN, TYPE_NUMERICN
        length = packet_io.read_byte
        check_max_length!(column_metadata, length)
        unless ALLOWED_DECIMAL_BYTE_LENGTHS.include?(length)
          raise ProtocolError, "Invalid DECIMAL/NUMERIC byte length #{length}"
        end
        return nil if length.zero?

        decode_decimal(packet_io.read_bytes(length), column_metadata.scale)
      when TYPE_GUID
        length = packet_io.read_byte
        return nil if length.zero?
        raise ProtocolError, "Invalid GUID byte length #{length}" unless length == 16

        decode_guid(packet_io.read_bytes(16), client_encoding)
      when TYPE_DATEN
        length = packet_io.read_byte
        return nil if length.zero?
        raise ProtocolError, "Invalid DATEN byte length #{length}" unless length == 3

        decode_date(packet_io.read_bytes(3))
      when TYPE_TIMEN
        length = packet_io.read_byte
        return nil if length.zero?
        expected = TIME_SCALE_LENGTHS.fetch(column_metadata.scale)
        unless ALLOWED_TIME_BYTE_LENGTHS.include?(length) && length == expected
          raise ProtocolError, "Invalid TIMEN byte length #{length} for scale #{column_metadata.scale}"
        end

        decode_time(packet_io.read_bytes(length), column_metadata.scale, timezone)
      when TYPE_DATETIME2N
        length = packet_io.read_byte
        return nil if length.zero?
        expected = TIME_SCALE_LENGTHS.fetch(column_metadata.scale) + 3
        unless ALLOWED_DATETIME2_BYTE_LENGTHS.include?(length) && length == expected
          raise ProtocolError, "Invalid DATETIME2N byte length #{length} for scale #{column_metadata.scale}"
        end

        decode_datetime2(packet_io.read_bytes(length), column_metadata.scale, timezone)
      when TYPE_DATETIMEOFFSETN
        length = packet_io.read_byte
        return nil if length.zero?
        expected = TIME_SCALE_LENGTHS.fetch(column_metadata.scale) + 5
        unless ALLOWED_DATETIMEOFFSET_BYTE_LENGTHS.include?(length) && length == expected
          raise ProtocolError, "Invalid DATETIMEOFFSETN byte length #{length} for scale #{column_metadata.scale}"
        end

        decode_datetimeoffset(packet_io.read_bytes(length), column_metadata.scale)
      when TYPE_BIGVARBIN, TYPE_BIGBINARY
        if column_metadata.is_plp
          read_plp_bytes(packet_io)
        else
          length = packet_io.read_uint16_le
          if length == 0xFFFF
            nil
          else
            check_max_length!(column_metadata, length)
            packet_io.read_bytes(length)
          end
        end
      when TYPE_BIGVARCHR, TYPE_BIGCHAR
        raw =
          if column_metadata.is_plp
            read_plp_bytes(packet_io)
          else
            length = packet_io.read_uint16_le
            if length == 0xFFFF
              nil
            else
              check_max_length!(column_metadata, length)
              packet_io.read_bytes(length)
            end
          end
        transcode_string(raw, column_metadata.encoding, client_encoding)
      when TYPE_NVARCHAR, TYPE_NCHAR
        raw =
          if column_metadata.is_plp
            read_plp_bytes(packet_io)
          else
            length = packet_io.read_uint16_le
            if length == 0xFFFF
              nil
            else
              check_max_length!(column_metadata, length)
              raise ProtocolError, "Invalid odd UTF-16LE byte length #{length}" unless length.even?

              packet_io.read_bytes(length)
            end
          end
        transcode_string(raw, Encoding::UTF_16LE, client_encoding)
      when TYPE_XML
        raw = read_plp_bytes(packet_io)
        transcode_string(raw, Encoding::UTF_16LE, client_encoding)
      when TYPE_UDT
        read_plp_bytes(packet_io)
      when TYPE_VECTOR
        length = packet_io.read_uint16_le
        return nil if length == 0xFFFF

        check_max_length!(column_metadata, length)
        decode_vector(packet_io.read_bytes(length), column_metadata.vector_dimension_type)
      when TYPE_IMAGE
        read_legacy_lob(packet_io)
      when TYPE_TEXT
        raw = read_legacy_lob(packet_io)
        transcode_string(raw, column_metadata.encoding, client_encoding)
      when TYPE_NTEXT
        raw = read_legacy_lob(packet_io)
        transcode_string(raw, Encoding::UTF_16LE, client_encoding)
      when TYPE_CHAR, TYPE_VARCHAR
        length = packet_io.read_byte
        raw = packet_io.read_bytes(length)
        transcode_string(raw, Collation::DEFAULT_ENCODING, client_encoding)
      when TYPE_BINARY, TYPE_VARBINARY
        length = packet_io.read_byte
        packet_io.read_bytes(length)
      when TYPE_SSVARIANT
        read_sql_variant(packet_io, timezone: timezone, client_encoding: client_encoding)
      else
        raise ProtocolError, "Unsupported TDS column value type 0x#{column_metadata.type_id.to_s(16)}"
      end
    end

    def read_plp_bytes(packet_io)
      declared_total_length = packet_io.read_uint64_le
      return nil if declared_total_length == PLP_NULL

      if declared_total_length != PLP_UNKNOWN_LENGTH && declared_total_length > MAX_ALLOWED_VALUE_BYTES
        raise ProtocolError, "PLP total length #{declared_total_length} exceeds limit"
      end

      output = String.new(encoding: Encoding::BINARY)
      total_read = 0
      loop do
        chunk_length = packet_io.read_uint32_le
        break if chunk_length.zero?

        if total_read + chunk_length > MAX_ALLOWED_VALUE_BYTES
          raise ProtocolError, "PLP payload exceeds #{MAX_ALLOWED_VALUE_BYTES} byte limit"
        end

        output << packet_io.read_bytes(chunk_length)
        total_read += chunk_length
      end
      output
    end

    def read_legacy_lob(packet_io)
      textptr_length = packet_io.read_byte
      return nil if textptr_length.zero?

      packet_io.read_bytes(textptr_length) # textptr
      packet_io.read_bytes(8) # timestamp
      data_length = packet_io.read_uint32_le
      return nil if data_length == 0xFFFF_FFFF
      if data_length > MAX_ALLOWED_VALUE_BYTES
        raise ProtocolError, "LOB length #{data_length} exceeds limit"
      end

      packet_io.read_bytes(data_length)
    end

    def read_sql_variant(packet_io, timezone:, client_encoding:)
      total_length = packet_io.read_uint32_le
      return nil if total_length.zero?
      if total_length > MAX_ALLOWED_VALUE_BYTES
        raise ProtocolError, "SQL_VARIANT length #{total_length} exceeds limit"
      end

      variant_bytes = packet_io.read_bytes(total_length)
      raise ProtocolError, 'truncated SQL_VARIANT header' if total_length < 2

      base_type = variant_bytes.getbyte(0)
      prop_length = variant_bytes.getbyte(1)
      offset = 2 + prop_length
      raise ProtocolError, 'truncated SQL_VARIANT properties' if offset > total_length

      properties = variant_bytes.byteslice(2, prop_length)
      value_bytes = variant_bytes.byteslice(offset, total_length - offset)

      case base_type
      when TYPE_INT1
        check_variant_lengths!(base_type, prop_length, 0, value_bytes.bytesize, 1)
        value_bytes.getbyte(0)
      when TYPE_BIT
        check_variant_lengths!(base_type, prop_length, 0, value_bytes.bytesize, 1)
        value_bytes.getbyte(0) != 0
      when TYPE_INT2
        check_variant_lengths!(base_type, prop_length, 0, value_bytes.bytesize, 2)
        value_bytes.unpack1('s<')
      when TYPE_INT4
        check_variant_lengths!(base_type, prop_length, 0, value_bytes.bytesize, 4)
        value_bytes.unpack1('l<')
      when TYPE_INT8
        check_variant_lengths!(base_type, prop_length, 0, value_bytes.bytesize, 8)
        value_bytes.unpack1('q<')
      when TYPE_FLT4
        check_variant_lengths!(base_type, prop_length, 0, value_bytes.bytesize, 4)
        value_bytes.unpack1('e')
      when TYPE_FLT8
        check_variant_lengths!(base_type, prop_length, 0, value_bytes.bytesize, 8)
        value_bytes.unpack1('E')
      when TYPE_MONEY4
        check_variant_lengths!(base_type, prop_length, 0, value_bytes.bytesize, 4)
        decode_money4(value_bytes)
      when TYPE_MONEY
        check_variant_lengths!(base_type, prop_length, 0, value_bytes.bytesize, 8)
        decode_money8(value_bytes)
      when TYPE_DATETIM4
        check_variant_lengths!(base_type, prop_length, 0, value_bytes.bytesize, 4)
        decode_datetime4(value_bytes, timezone)
      when TYPE_DATETIME
        check_variant_lengths!(base_type, prop_length, 0, value_bytes.bytesize, 8)
        decode_datetime8(value_bytes, timezone)
      when TYPE_DATEN
        check_variant_lengths!(base_type, prop_length, 0, value_bytes.bytesize, 3)
        decode_date(value_bytes)
      when TYPE_TIMEN
        check_variant_prop_length!(base_type, prop_length, 1)
        scale = properties.getbyte(0)
        raise ProtocolError, "Invalid SQL_VARIANT TIME scale #{scale}" unless TIME_SCALE_LENGTHS.key?(scale)
        expected = TIME_SCALE_LENGTHS.fetch(scale)
        check_variant_value_length!(base_type, value_bytes.bytesize, expected)
        decode_time(value_bytes, scale, timezone)
      when TYPE_DATETIME2N
        check_variant_prop_length!(base_type, prop_length, 1)
        scale = properties.getbyte(0)
        raise ProtocolError, "Invalid SQL_VARIANT DATETIME2 scale #{scale}" unless TIME_SCALE_LENGTHS.key?(scale)
        expected = TIME_SCALE_LENGTHS.fetch(scale) + 3
        check_variant_value_length!(base_type, value_bytes.bytesize, expected)
        decode_datetime2(value_bytes, scale, timezone)
      when TYPE_DATETIMEOFFSETN
        check_variant_prop_length!(base_type, prop_length, 1)
        scale = properties.getbyte(0)
        raise ProtocolError, "Invalid SQL_VARIANT DATETIMEOFFSET scale #{scale}" unless TIME_SCALE_LENGTHS.key?(scale)
        expected = TIME_SCALE_LENGTHS.fetch(scale) + 5
        check_variant_value_length!(base_type, value_bytes.bytesize, expected)
        decode_datetimeoffset(value_bytes, scale)
      when TYPE_DECIMALN, TYPE_NUMERICN
        check_variant_prop_length!(base_type, prop_length, 2)
        precision = properties.getbyte(0)
        scale = properties.getbyte(1)
        raise ProtocolError, "Invalid SQL_VARIANT DECIMAL precision #{precision}" unless (1..38).cover?(precision)
        raise ProtocolError, "Invalid SQL_VARIANT DECIMAL scale #{scale}" unless (0..precision).cover?(scale)
        unless ALLOWED_DECIMAL_BYTE_LENGTHS.include?(value_bytes.bytesize) && value_bytes.bytesize > 0
          raise ProtocolError, "Invalid SQL_VARIANT DECIMAL byte length #{value_bytes.bytesize}"
        end
        decode_decimal(value_bytes, scale)
      when TYPE_GUID
        check_variant_lengths!(base_type, prop_length, 0, value_bytes.bytesize, 16)
        decode_guid(value_bytes, client_encoding)
      when TYPE_BIGVARBIN, TYPE_BIGBINARY
        check_variant_prop_length!(base_type, prop_length, 2)
        value_bytes
      when TYPE_BIGVARCHR, TYPE_BIGCHAR
        check_variant_prop_length!(base_type, prop_length, 7)
        source_encoding = Collation.encoding_for(properties.byteslice(0, 5))
        transcode_string(value_bytes, source_encoding, client_encoding)
      when TYPE_NVARCHAR, TYPE_NCHAR
        check_variant_prop_length!(base_type, prop_length, 7)
        raise ProtocolError, "Invalid odd SQL_VARIANT UTF-16LE byte length #{value_bytes.bytesize}" unless value_bytes.bytesize.even?
        transcode_string(value_bytes, Encoding::UTF_16LE, client_encoding)
      else
        raise ProtocolError, "Unsupported SQL_VARIANT base type 0x#{base_type.to_s(16)}"
      end
    end

    def decode_money4(bytes)
      scaled = bytes.unpack1('l<')
      format_scaled_decimal(scaled, 4)
    end

    # TDS 8-byte MONEY encodes the signed 64-bit scaled integer as high signed int32
    # followed by low unsigned uint32 (middle-endian word order per [MS-TDS] 2.2.5.5.1).
    def decode_money8(bytes)
      high, low = bytes.unpack('l<V')
      scaled = (high << 32) | low
      format_scaled_decimal(scaled, 4)
    end

    def decode_decimal(bytes, scale)
      sign_byte = bytes.getbyte(0)
      unless sign_byte == 0 || sign_byte == 1
        raise ProtocolError, "Invalid DECIMAL/NUMERIC sign byte #{sign_byte}"
      end
      magnitude = 0
      (1...bytes.bytesize).each do |index|
        magnitude |= bytes.getbyte(index) << (8 * (index - 1))
      end
      signed_value = sign_byte.zero? ? -magnitude : magnitude
      format_scaled_decimal(signed_value, scale)
    end

    def format_scaled_decimal(integer_value, scale)
      return BigDecimal(integer_value) if scale.nil? || scale.zero?

      negative = integer_value < 0
      digits = integer_value.abs.to_s
      if digits.length <= scale
        text = "0.#{'0' * (scale - digits.length)}#{digits}"
      else
        split_at = digits.length - scale
        text = "#{digits[0, split_at]}.#{digits[split_at, scale]}"
      end
      BigDecimal(negative ? "-#{text}" : text)
    end

    # Mixed-endian GUID layout per [MS-TDS] / RFC 4122 MS variant.
    def decode_guid(bytes, client_encoding)
      part1, part2, part3, rest = bytes.unpack('Vvva8')
      tail = rest.unpack1('H*')
      guid = format(
        '%08X-%04X-%04X-%s-%s',
        part1,
        part2,
        part3,
        tail[0, 4].upcase,
        tail[4, 12].upcase,
      )
      guid.encode(client_encoding)
    end

    def decode_date(bytes)
      days = bytes.getbyte(0) | (bytes.getbyte(1) << 8) | (bytes.getbyte(2) << 16)
      # Date::GREGORIAN avoids the 1582 Julian-to-Gregorian calendar gap in Ruby's default Date::ITALY.
      Date.jd(JD_0001_01_01 + days, Date::GREGORIAN)
    end

    def decode_datetime4(bytes, timezone)
      days, minutes = bytes.unpack('vv')
      date = Date.jd(JD_1900_01_01 + days, Date::GREGORIAN)
      hour, minute = minutes.divmod(60)
      build_time(date.year, date.month, date.day, hour, minute, 0, timezone)
    end

    def decode_datetime8(bytes, timezone)
      days, ticks = bytes.unpack('l<V')
      date = Date.jd(JD_1900_01_01 + days, Date::GREGORIAN)
      # SQL Server ticks are 1/300th of a second; round to milliseconds (.000, .003, .007).
      total_milliseconds = (ticks * 1000 + 150) / 300
      total_seconds, milliseconds = total_milliseconds.divmod(1000)
      hour, remainder = total_seconds.divmod(3600)
      minute, second = remainder.divmod(60)
      second_value = milliseconds.zero? ? second : second + Rational(milliseconds, 1000)
      build_time(date.year, date.month, date.day, hour, minute, second_value, timezone)
    end

    def decode_time_ticks(bytes)
      ticks = 0
      bytes.bytesize.times do |index|
        ticks |= bytes.getbyte(index) << (8 * index)
      end
      ticks
    end

    def decode_time(bytes, scale, timezone)
      ticks = decode_time_ticks(bytes)
      divisor = SCALE_DIVISORS.fetch(scale)
      total_seconds, fractional_ticks = ticks.divmod(divisor)
      hour, remainder = total_seconds.divmod(3600)
      minute, second = remainder.divmod(60)
      second_value = fractional_ticks.zero? ? second : second + Rational(fractional_ticks, divisor)
      build_time(1900, 1, 1, hour, minute, second_value, timezone)
    end

    def decode_datetime2(bytes, scale, timezone)
      date_bytes = bytes.byteslice(bytes.bytesize - 3, 3)
      time_bytes = bytes.byteslice(0, bytes.bytesize - 3)
      date = decode_date(date_bytes)
      ticks = decode_time_ticks(time_bytes)
      divisor = SCALE_DIVISORS.fetch(scale)
      total_seconds, fractional_ticks = ticks.divmod(divisor)
      hour, remainder = total_seconds.divmod(3600)
      minute, second = remainder.divmod(60)
      second_value = fractional_ticks.zero? ? second : second + Rational(fractional_ticks, divisor)
      build_time(date.year, date.month, date.day, hour, minute, second_value, timezone)
    end

    # DATETIMEOFFSET wire date+time is stored in UTC; add offset_minutes to recover
    # the wall-clock time carrying its original UTC offset (ignoring :timezone option).
    def decode_datetimeoffset(bytes, scale)
      offset_minutes = bytes.byteslice(bytes.bytesize - 2, 2).unpack1('s<')
      unless (-840..840).cover?(offset_minutes)
        raise ProtocolError, "Invalid DATETIMEOFFSET offset minutes #{offset_minutes}"
      end
      date_bytes = bytes.byteslice(bytes.bytesize - 5, 3)
      time_bytes = bytes.byteslice(0, bytes.bytesize - 5)
      utc_time = decode_datetime2_utc(time_bytes, date_bytes, scale)
      utc_time.getlocal(offset_minutes * 60)
    end

    def decode_datetime2_utc(time_bytes, date_bytes, scale)
      date = decode_date(date_bytes)
      ticks = decode_time_ticks(time_bytes)
      divisor = SCALE_DIVISORS.fetch(scale)
      total_seconds, fractional_ticks = ticks.divmod(divisor)
      hour, remainder = total_seconds.divmod(3600)
      minute, second = remainder.divmod(60)
      second_value = fractional_ticks.zero? ? second : second + Rational(fractional_ticks, divisor)
      Time.utc(date.year, date.month, date.day, hour, minute, second_value)
    end

    def build_time(year, month, day, hour, minute, second_value, timezone)
      case timezone
      when :utc
        Time.utc(year, month, day, hour, minute, second_value)
      when :local
        Time.local(year, month, day, hour, minute, second_value)
      else
        raise ArgumentError, "invalid :timezone option #{timezone.inspect} (expected #{ALLOWED_TIMEZONES.inspect})"
      end
    end

    def transcode_string(raw, source_encoding, client_encoding)
      return nil if raw.nil?

      raw.force_encoding(source_encoding)
      unless raw.valid_encoding?
        raise ProtocolError, "Invalid #{source_encoding.name} byte sequence in TDS string value"
      end
      return raw if source_encoding == client_encoding

      raw.encode(client_encoding)
    rescue EncodingError => error
      raise ProtocolError, "Cannot transcode #{source_encoding.name} to #{client_encoding.name}: #{error.message}"
    end

    def check_variant_lengths!(base_type, prop_length, expected_prop, value_length, expected_value)
      check_variant_prop_length!(base_type, prop_length, expected_prop)
      check_variant_value_length!(base_type, value_length, expected_value)
    end

    def check_variant_prop_length!(base_type, prop_length, expected_prop)
      return if prop_length == expected_prop

      raise ProtocolError,
            "Invalid SQL_VARIANT property length #{prop_length} for base type 0x#{base_type.to_s(16)} (expected #{expected_prop})"
    end

    def check_variant_value_length!(base_type, value_length, expected_value)
      return if value_length == expected_value

      raise ProtocolError,
            "Invalid SQL_VARIANT value length #{value_length} for base type 0x#{base_type.to_s(16)} (expected #{expected_value})"
    end

    def check_max_length!(column_metadata, length)
      max_length = column_metadata.max_length
      return if max_length.nil? || length <= max_length

      raise ProtocolError,
            "Column #{column_metadata.name.inspect} value length #{length} exceeds declared max_length #{max_length}"
    end

    def vector_element_bytes(dimension_type)
      case dimension_type
      when VECTOR_DIM_FLOAT32 then 4
      when VECTOR_DIM_FLOAT16 then 2
      else
        raise ProtocolError, "Unsupported vector dimension type 0x#{dimension_type.to_s(16)}"
      end
    end

    def decode_vector(bytes, dimension_type)
      element_bytes = vector_element_bytes(dimension_type)
      if bytes.bytesize < VECTOR_HEADER_LENGTH
        raise ProtocolError, "Invalid vector value: expected at least #{VECTOR_HEADER_LENGTH} bytes, got #{bytes.bytesize}"
      end

      if bytes.getbyte(0) != VECTOR_LAYOUT_FORMAT || bytes.getbyte(1) != VECTOR_LAYOUT_VERSION
        raise ProtocolError, "Unsupported vector layout 0x#{bytes.getbyte(0).to_s(16)} version #{bytes.getbyte(1)}"
      end

      if bytes.getbyte(4) != dimension_type
        raise ProtocolError,
              "Invalid vector value: dimension type 0x#{bytes.getbyte(4).to_s(16)} does not match column 0x#{dimension_type.to_s(16)}"
      end

      dimensions = bytes.unpack1('v', offset: 2)
      expected_length = VECTOR_HEADER_LENGTH + (dimensions * element_bytes)
      if bytes.bytesize != expected_length
        raise ProtocolError,
              "Invalid vector value: #{dimensions} dimensions require #{expected_length} bytes, got #{bytes.bytesize}"
      end

      if dimension_type == VECTOR_DIM_FLOAT32
        bytes.unpack("e#{dimensions}", offset: VECTOR_HEADER_LENGTH)
      else
        bytes.unpack("v#{dimensions}", offset: VECTOR_HEADER_LENGTH).map { |half| decode_float16(half) }
      end
    end

    def decode_float16(bits)
      sign = (bits & 0x8000).zero? ? 1.0 : -1.0
      exponent = (bits >> 10) & 0x1F
      fraction = bits & 0x03FF

      if exponent.zero?
        fraction.zero? ? (sign * 0.0) : (sign * (fraction / 1024.0) * (2.0**-14))
      elsif exponent == 0x1F
        fraction.zero? ? (sign * Float::INFINITY) : Float::NAN
      else
        sign * (1.0 + (fraction / 1024.0)) * (2.0**(exponent - 15))
      end
    end
  end
end
