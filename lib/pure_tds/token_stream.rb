# frozen_string_literal: true

require_relative 'types'

module PureTds
  # Streaming [MS-TDS] 2.2.7 token parser.
  # Reads tokens directly from PacketIo without buffering whole result sets.
  class TokenStream
    TOKEN_RETURNSTATUS = 0x79
    TOKEN_COLMETADATA = 0x81
    TOKEN_TABNAME = 0xA4
    TOKEN_COLINFO = 0xA5
    TOKEN_ORDER = 0xA9
    TOKEN_ERROR = 0xAA
    TOKEN_INFO = 0xAB
    TOKEN_RETURNVALUE = 0xAC
    TOKEN_LOGINACK = 0xAD
    TOKEN_FEATUREEXTACK = 0xAE
    TOKEN_ROW = 0xD1
    TOKEN_NBCROW = 0xD2
    TOKEN_ENVCHANGE = 0xE3
    TOKEN_SSPI = 0xED
    TOKEN_DONE = 0xFD
    TOKEN_DONEPROC = 0xFE
    TOKEN_DONEINPROC = 0xFF

    DONE_MORE = 0x0001
    DONE_ERROR = 0x0002
    DONE_COUNT = 0x0010
    DONE_ATTN = 0x0020

    ENVCHANGE_DATABASE = 1
    ENVCHANGE_LANGUAGE = 2
    ENVCHANGE_CHARSET = 3
    ENVCHANGE_PACKET_SIZE = 4
    ENVCHANGE_UNICODE_DATA_SORT_ID = 5
    ENVCHANGE_UNICODE_COMPARISON_STYLE = 6
    ENVCHANGE_COLLATION = 7
    ENVCHANGE_BEGIN_TRAN = 8
    ENVCHANGE_COMMIT_TRAN = 9
    ENVCHANGE_ROLLBACK_TRAN = 10
    ENVCHANGE_ENLIST_DTC = 11
    ENVCHANGE_DEFECT_TRAN = 12
    ENVCHANGE_REALTIME_LOG_SHIPPING = 13
    ENVCHANGE_PROMOTE_TRAN = 15
    ENVCHANGE_TRAN_MANAGER_ADDRESS = 16
    ENVCHANGE_TRAN_ENDED = 17
    ENVCHANGE_RESET_CONNECTION = 18
    ENVCHANGE_USER_INSTANCE = 19
    ENVCHANGE_ROUTING = 20

    MAX_COLUMN_COUNT = 30_000
    MAX_FEATUREEXTACK_BYTES = 1_048_576
    COLMETADATA_FLAG_HIDDEN = 0x2000
    COLINFO_STATUS_EXPRESSION = 0x04
    COLINFO_STATUS_KEY = 0x08
    COLINFO_STATUS_HIDDEN = 0x10
    COLINFO_STATUS_DIFFERENT_NAME = 0x20

    attr_reader :packet_io

    def initialize(packet_io)
      @packet_io = packet_io
    end

    def read_token
      token_type = @packet_io.read_byte
      case token_type
      when TOKEN_COLMETADATA
        [:colmetadata, read_colmetadata]
      when TOKEN_ROW
        [:row]
      when TOKEN_NBCROW
        [:nbcrow]
      when TOKEN_DONE, TOKEN_DONEPROC, TOKEN_DONEINPROC
        [:done, read_done(token_type)]
      when TOKEN_RETURNSTATUS
        [:return_status, @packet_io.read_int32_le]
      when TOKEN_ERROR
        [:error, read_error_or_info]
      when TOKEN_INFO
        [:info, read_error_or_info]
      when TOKEN_ENVCHANGE
        [:envchange, read_envchange]
      when TOKEN_LOGINACK
        [:loginack, read_loginack]
      when TOKEN_FEATUREEXTACK
        [:featureextack, read_featureextack]
      when TOKEN_ORDER
        length = @packet_io.read_uint16_le
        @packet_io.read_bytes(length)
        [:order]
      when TOKEN_TABNAME
        [:tabname, read_tabname]
      when TOKEN_COLINFO
        [:colinfo, read_colinfo]
      when TOKEN_SSPI
        length = @packet_io.read_uint16_le
        [:sspi, @packet_io.read_bytes(length)]
      when TOKEN_RETURNVALUE
        [:return_value, skip_return_value]
      else
        raise ProtocolError, "Unexpected TDS token type 0x#{token_type.to_s(16)}"
      end
    end

    def read_row_values(columns, timezone:, client_encoding:)
      columns.map do |column_metadata|
        Types.read_value(
          @packet_io,
          column_metadata,
          timezone: timezone,
          client_encoding: client_encoding,
        )
      end
    end

    def read_nbcrow_values(columns, timezone:, client_encoding:)
      bitmap_length = (columns.length + 7) / 8
      null_bitmap = @packet_io.read_bytes(bitmap_length)
      columns.each_with_index.map do |column_metadata, index|
        is_null = (null_bitmap.getbyte(index >> 3) & (1 << (index & 7))) != 0
        if is_null
          nil
        else
          Types.read_value(
            @packet_io,
            column_metadata,
            timezone: timezone,
            client_encoding: client_encoding,
          )
        end
      end
    end

    def read_row_into_hash(columns, keys, timezone:, client_encoding:)
      row = {}
      index = 0
      limit = columns.length
      while index < limit
        row[keys[index]] = Types.read_value(
          @packet_io,
          columns[index],
          timezone: timezone,
          client_encoding: client_encoding,
        )
        index += 1
      end
      row
    end

    def read_nbcrow_into_hash(columns, keys, timezone:, client_encoding:)
      limit = columns.length
      bitmap_length = (limit + 7) >> 3
      null_bitmap = @packet_io.read_bytes(bitmap_length)
      row = {}
      index = 0
      while index < limit
        is_null = (null_bitmap.getbyte(index >> 3) & (1 << (index & 7))) != 0
        row[keys[index]] =
          if is_null
            nil
          else
            Types.read_value(
              @packet_io,
              columns[index],
              timezone: timezone,
              client_encoding: client_encoding,
            )
          end
        index += 1
      end
      row
    end

    def skip_row_values(columns)
      columns.each do |column_metadata|
        Types.read_value(@packet_io, column_metadata, timezone: :utc, client_encoding: Encoding::UTF_8)
      end
    end

    def skip_nbcrow_values(columns)
      bitmap_length = (columns.length + 7) / 8
      null_bitmap = @packet_io.read_bytes(bitmap_length)
      columns.each_with_index do |column_metadata, index|
        is_null = (null_bitmap.getbyte(index >> 3) & (1 << (index & 7))) != 0
        next if is_null

        Types.read_value(@packet_io, column_metadata, timezone: :utc, client_encoding: Encoding::UTF_8)
      end
    end

    private

    def read_colmetadata
      column_count = @packet_io.read_uint16_le
      return [] if column_count == 0xFFFF

      if column_count > MAX_COLUMN_COUNT
        raise ProtocolError, "COLMETADATA column count #{column_count} exceeds limit #{MAX_COLUMN_COUNT}"
      end

      Array.new(column_count) do
        user_type = @packet_io.read_uint32_le
        flags = @packet_io.read_uint16_le
        column_metadata = Types.read_type_info(@packet_io)
        column_metadata.user_type = user_type
        column_metadata.flags = flags
        column_metadata.hidden = (flags & COLMETADATA_FLAG_HIDDEN) != 0
        column_metadata.name = @packet_io.read_b_varchar
        column_metadata
      end
    end

    def read_done(token_type)
      status = @packet_io.read_uint16_le
      current_command = @packet_io.read_uint16_le
      row_count = @packet_io.read_uint64_le
      {
        token_type: token_type,
        status: status,
        current_command: current_command,
        row_count: row_count,
        more?: (status & DONE_MORE) != 0,
        error?: (status & DONE_ERROR) != 0,
        has_count?: (status & DONE_COUNT) != 0,
        attention?: (status & DONE_ATTN) != 0,
      }
    end

    def read_error_or_info
      length = @packet_io.read_uint16_le
      payload = @packet_io.read_bytes(length)
      raise ProtocolError, 'truncated ERROR/INFO token' if length < 10

      cursor = 0
      number = payload.byteslice(cursor, 4).unpack1('l<')
      cursor += 4
      state = payload.getbyte(cursor)
      cursor += 1
      severity = payload.getbyte(cursor)
      cursor += 1
      message, cursor = read_us_varchar_from(payload, cursor)
      server_name, cursor = read_b_varchar_from(payload, cursor)
      proc_name, cursor = read_b_varchar_from(payload, cursor)
      line_number = cursor + 4 <= payload.bytesize ? payload.byteslice(cursor, 4).unpack1('V') : 0

      {
        number: number,
        state: state,
        severity: severity,
        message: message,
        server_name: server_name,
        proc_name: proc_name,
        line_number: line_number,
      }
    end

    def read_envchange
      length = @packet_io.read_uint16_le
      payload = @packet_io.read_bytes(length)
      return { env_type: nil } if length.zero?

      env_type = payload.getbyte(0)
      cursor = 1

      case env_type
      when ENVCHANGE_DATABASE, ENVCHANGE_LANGUAGE, ENVCHANGE_CHARSET,
           ENVCHANGE_UNICODE_DATA_SORT_ID, ENVCHANGE_UNICODE_COMPARISON_STYLE,
           ENVCHANGE_REALTIME_LOG_SHIPPING, ENVCHANGE_USER_INSTANCE
        new_value, cursor = read_b_varchar_from(payload, cursor)
        old_value, _cursor = read_b_varchar_from(payload, cursor)
        { env_type: env_type, new_value: new_value, old_value: old_value }
      when ENVCHANGE_PACKET_SIZE
        new_value, cursor = read_b_varchar_from(payload, cursor)
        old_value, _cursor = read_b_varchar_from(payload, cursor)
        unless new_value.match?(/\A\d+\z/) && (512..32_767).cover?(new_value.to_i)
          raise ProtocolError, "Server sent an invalid packet size: #{new_value.inspect}"
        end
        { env_type: env_type, new_value: new_value, old_value: old_value }
      when ENVCHANGE_COLLATION
        new_bytes, cursor = read_b_varbyte_from(payload, cursor)
        old_bytes, _cursor = read_b_varbyte_from(payload, cursor)
        unless new_bytes.empty?
          Collation.encoding_for(new_bytes)
        end
        { env_type: env_type, new_value: new_bytes, old_value: old_bytes }
      when ENVCHANGE_BEGIN_TRAN, ENVCHANGE_COMMIT_TRAN, ENVCHANGE_ROLLBACK_TRAN,
           ENVCHANGE_ENLIST_DTC, ENVCHANGE_DEFECT_TRAN,
           ENVCHANGE_TRAN_MANAGER_ADDRESS, ENVCHANGE_TRAN_ENDED,
           ENVCHANGE_RESET_CONNECTION
        new_bytes, cursor = read_b_varbyte_from(payload, cursor)
        old_bytes, _cursor = read_b_varbyte_from(payload, cursor)
        { env_type: env_type, new_value: new_bytes, old_value: old_bytes }
      when ENVCHANGE_PROMOTE_TRAN
        new_bytes, cursor = read_l_varbyte_from(payload, cursor)
        old_bytes, _cursor = read_b_varbyte_from(payload, cursor)
        { env_type: env_type, new_value: new_bytes, old_value: old_bytes }
      when ENVCHANGE_ROUTING
        raise ProtocolError, 'truncated ENVCHANGE_ROUTING length' if cursor + 2 > payload.bytesize

        routing_length = payload.unpack1('v', offset: cursor)
        cursor += 2
        if routing_length < 5 || cursor + routing_length > payload.bytesize
          raise ProtocolError, 'truncated ENVCHANGE_ROUTING payload'
        end

        routing_data = payload.byteslice(cursor, routing_length)
        cursor += routing_length
        protocol = routing_data.getbyte(0)
        raise ProtocolError, "Unsupported ENVCHANGE_ROUTING protocol #{protocol}" unless protocol.zero?

        port = routing_data.unpack1('v', offset: 1)
        raise ProtocolError, "Invalid ENVCHANGE_ROUTING port #{port}" if port.zero?

        host, routing_cursor = read_us_varchar_from(routing_data, 3)
        raise ProtocolError, 'Malformed ENVCHANGE_ROUTING payload' unless routing_cursor == routing_data.bytesize

        if cursor + 2 <= payload.bytesize
          old_length = payload.unpack1('v', offset: cursor)
          cursor += 2
          if cursor + old_length > payload.bytesize
            raise ProtocolError, 'truncated ENVCHANGE_ROUTING old value'
          end
        end
        { env_type: env_type, host: host, port: port }
      else
        raise ProtocolError, "Unsupported ENVCHANGE subtype #{env_type}"
      end
    end

    def read_loginack
      length = @packet_io.read_uint16_le
      payload = @packet_io.read_bytes(length)
      raise ProtocolError, 'Malformed LOGINACK token' if length < 10

      _interface = payload.getbyte(0)
      tds_version = payload.byteslice(1, 4).unpack1('N')
      program_name, cursor = read_b_varchar_from(payload, 5)
      raise ProtocolError, 'Malformed LOGINACK token' unless cursor + 4 == payload.bytesize

      program_version = payload.byteslice(cursor, 4).unpack('CCCC')
      {
        tds_version: tds_version,
        program_name: program_name,
        program_version: program_version,
      }
    end

    def read_featureextack
      acknowledged = {}
      loop do
        feature_id = @packet_io.read_byte
        break if feature_id == 0xFF

        data_length = @packet_io.read_uint32_le
        if data_length > MAX_FEATUREEXTACK_BYTES
          raise ProtocolError, "FEATUREEXTACK data length #{data_length} exceeds limit #{MAX_FEATUREEXTACK_BYTES}"
        end
        acknowledged[feature_id] = @packet_io.read_bytes(data_length)
      end
      acknowledged
    end

    def read_tabname
      length = @packet_io.read_uint16_le
      payload = @packet_io.read_bytes(length)
      cursor = 0
      tables = []
      while cursor < payload.bytesize
        part_count = payload.getbyte(cursor)
        cursor += 1
        parts = []
        part_count.times do
          part, cursor = read_us_varchar_from(payload, cursor)
          parts << part
        end
        tables << parts
      end
      tables
    end

    def read_colinfo
      length = @packet_io.read_uint16_le
      payload = @packet_io.read_bytes(length)
      cursor = 0
      entries = []
      while cursor < payload.bytesize
        raise ProtocolError, 'Malformed COLINFO token' if cursor + 3 > payload.bytesize

        col_num = payload.getbyte(cursor)
        table_num = payload.getbyte(cursor + 1)
        status = payload.getbyte(cursor + 2)
        cursor += 3
        col_name = nil
        if (status & COLINFO_STATUS_DIFFERENT_NAME) != 0
          raise ProtocolError, 'Malformed COLINFO token' if cursor >= payload.bytesize

          char_count = payload.getbyte(cursor)
          if cursor + 1 + (char_count * 2) > payload.bytesize
            raise ProtocolError, 'Malformed COLINFO token'
          end
          col_name, cursor = read_b_varchar_from(payload, cursor)
        end
        entries << {
          col_num: col_num,
          table_num: table_num,
          expression: (status & COLINFO_STATUS_EXPRESSION) != 0,
          key: (status & COLINFO_STATUS_KEY) != 0,
          hidden: (status & COLINFO_STATUS_HIDDEN) != 0,
          col_name: col_name,
        }
      end
      raise ProtocolError, 'Malformed COLINFO token' unless cursor == payload.bytesize

      entries
    end

    def skip_return_value
      _param_ordinal = @packet_io.read_uint16_le
      _param_name = @packet_io.read_b_varchar
      _status = @packet_io.read_byte
      _user_type = @packet_io.read_uint32_le
      _flags = @packet_io.read_uint16_le
      column_metadata = Types.read_type_info(@packet_io)
      Types.read_value(@packet_io, column_metadata, timezone: :utc, client_encoding: Encoding::UTF_8)
    end

    def read_b_varchar_from(payload, cursor)
      return ['', cursor] if cursor >= payload.bytesize

      char_count = payload.getbyte(cursor)
      cursor += 1
      byte_length = char_count * 2
      raise ProtocolError, 'truncated B_VARCHAR in token' if cursor + byte_length > payload.bytesize

      raw = payload.byteslice(cursor, byte_length).force_encoding(Encoding::UTF_16LE)
      raise ProtocolError, 'Invalid UTF-16LE sequence in TDS token' unless raw.valid_encoding?

      [raw.encode(Encoding::UTF_8), cursor + byte_length]
    end

    def read_us_varchar_from(payload, cursor)
      return ['', cursor] if cursor + 2 > payload.bytesize

      char_count = payload.byteslice(cursor, 2).unpack1('v')
      cursor += 2
      byte_length = char_count * 2
      raise ProtocolError, 'truncated US_VARCHAR in token' if cursor + byte_length > payload.bytesize

      raw = payload.byteslice(cursor, byte_length).force_encoding(Encoding::UTF_16LE)
      raise ProtocolError, 'Invalid UTF-16LE sequence in TDS token' unless raw.valid_encoding?

      [raw.encode(Encoding::UTF_8), cursor + byte_length]
    end

    def read_b_varbyte_from(payload, cursor)
      return [String.new(encoding: Encoding::BINARY), cursor] if cursor >= payload.bytesize

      byte_length = payload.getbyte(cursor)
      cursor += 1
      raise ProtocolError, 'truncated B_VARBYTE in token' if cursor + byte_length > payload.bytesize

      [payload.byteslice(cursor, byte_length), cursor + byte_length]
    end

    def read_l_varbyte_from(payload, cursor)
      raise ProtocolError, 'truncated L_VARBYTE length in token' if cursor + 4 > payload.bytesize

      byte_length = payload.unpack1('V', offset: cursor)
      cursor += 4
      raise ProtocolError, 'truncated L_VARBYTE in token' if cursor + byte_length > payload.bytesize

      [payload.byteslice(cursor, byte_length), cursor + byte_length]
    end
  end
end
