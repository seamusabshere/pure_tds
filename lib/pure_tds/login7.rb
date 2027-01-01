# frozen_string_literal: true

require 'socket'

module PureTds
  # Builds [MS-TDS] 2.2.6.4 LOGIN7 payloads (packet type 0x10).
  module Login7
    PACKET_TYPE = 0x10

    TDS_VERSION_73 = 0x730B_0003
    TDS_VERSION_74 = 0x7400_0004
    TDS_VERSION_80 = 0x0800_0000

    # OptionFlags1
    F_USE_DB = 0x20
    F_INIT_DB_FATAL = 0x40
    F_SET_LANG_ON = 0x80

    # OptionFlags2
    F_ODBC = 0x02

    # TypeFlags
    F_READ_ONLY_INTENT = 0x01

    # OptionFlags3
    F_UNKNOWN_COLLATION_HANDLING = 0x08
    F_EXTENSION = 0x10

    # FeatureExt IDs
    FEATURE_FEDAUTH = 0x02
    FEATURE_TERMINATOR = 0xFF
    FEDAUTH_LIBRARY_SECURITY_TOKEN = 0x02

    FIXED_HEADER_SIZE = 94

    module_function

    def obfuscate_password(password)
      raw_bytes = password.to_s.encode(Encoding::UTF_16LE).b
      obfuscated = String.new(encoding: Encoding::BINARY, capacity: raw_bytes.bytesize)
      raw_bytes.each_byte do |byte|
        swapped = ((byte << 4) | (byte >> 4)) & 0xFF
        obfuscated << (swapped ^ 0xA5)
      end
      obfuscated
    end

    def build(
      host:,
      username: '',
      password: '',
      database: '',
      appname: 'PureTds',
      hostname: Socket.gethostname,
      packet_size: 4096,
      tds_version: TDS_VERSION_74,
      read_only_intent: false,
      access_token: nil,
      language: '',
      client_interface_name: 'PureTds'
    )
      variable_data = String.new(encoding: Encoding::BINARY)
      current_offset = FIXED_HEADER_SIZE

      append_utf16 = lambda do |text|
        encoded = text.to_s.encode(Encoding::UTF_16LE).b
        offset = current_offset
        char_count = encoded.bytesize / 2
        variable_data << encoded
        current_offset += encoded.bytesize
        [char_count.zero? ? 0 : offset, char_count]
      end

      ib_hostname, cch_hostname = append_utf16.call(hostname.to_s[0, 128])
      # Ensure the first offset is never zero per [MS-TDS] 2.2.6.4.
      ib_hostname = FIXED_HEADER_SIZE if ib_hostname.zero?

      if access_token
        ib_username = 0
        cch_username = 0
        ib_password = 0
        cch_password = 0
      else
        ib_username, cch_username = append_utf16.call(username)
        obfuscated_password = obfuscate_password(password)
        cch_password = obfuscated_password.bytesize / 2
        ib_password = cch_password.zero? ? 0 : current_offset
        variable_data << obfuscated_password
        current_offset += obfuscated_password.bytesize
      end

      ib_appname, cch_appname = append_utf16.call(appname.to_s[0, 128])
      ib_server_name, cch_server_name = append_utf16.call(host.to_s[0, 128])

      ib_extension = 0
      cb_extension = 0
      feature_extension_data = nil

      if access_token
        token_bytes = access_token.to_s.encode(Encoding::UTF_16LE).b
        # Library byte (0x02 = SecurityToken) + echo flag (0x00) + uint32 LE token byte length + token
        feature_data = [FEDAUTH_LIBRARY_SECURITY_TOKEN, token_bytes.bytesize].pack('CV') + token_bytes
        feature_extension_data =
          [FEATURE_FEDAUTH, feature_data.bytesize].pack('CV') +
          feature_data +
          [FEATURE_TERMINATOR].pack('C')

        # 4-byte placeholder holds the offset to FeatureExt placed after variable strings.
        ib_extension = current_offset
        cb_extension = 4
        extension_pointer_position = variable_data.bytesize
        variable_data << "\x00\x00\x00\x00".b
        current_offset += 4
      end

      ib_client_interface_name, cch_client_interface_name =
        append_utf16.call(client_interface_name.to_s[0, 128])
      ib_language, cch_language = append_utf16.call(language)
      ib_database, cch_database = append_utf16.call(database)

      if feature_extension_data
        variable_data[extension_pointer_position, 4] = [current_offset].pack('V')
        variable_data << feature_extension_data
        current_offset += feature_extension_data.bytesize
      end

      option_flags_1 = F_USE_DB | F_INIT_DB_FATAL | F_SET_LANG_ON
      option_flags_2 = F_ODBC
      type_flags = read_only_intent ? F_READ_ONLY_INTENT : 0
      option_flags_3 = F_UNKNOWN_COLLATION_HANDLING
      option_flags_3 |= F_EXTENSION if feature_extension_data

      client_timezone_minutes = -(Time.now.utc_offset / 60)
      client_lcid = 0x0000_0409
      client_id = "\x00\x00\x00\x00\x00\x00".b

      total_length = FIXED_HEADER_SIZE + variable_data.bytesize
      header = [
        total_length,
        tds_version,
        packet_size,
        0x0700_0000,
        Process.pid & 0xFFFF_FFFF,
        0,
        option_flags_1,
        option_flags_2,
        type_flags,
        option_flags_3,
        client_timezone_minutes,
        client_lcid,
        ib_hostname, cch_hostname,
        ib_username, cch_username,
        ib_password, cch_password,
        ib_appname, cch_appname,
        ib_server_name, cch_server_name,
        ib_extension, cb_extension,
        ib_client_interface_name, cch_client_interface_name,
        ib_language, cch_language,
        ib_database, cch_database,
      ].pack('VVVVVVCCCCl<V' + 'vv' * 9)

      trailer = client_id + [
        0, 0, # ibSSPI, cbSSPI
        0, 0, # ibAtchDBFile, cchAtchDBFile
        0, 0, # ibChangePassword, cchChangePassword
        0,    # cbSSPILong
      ].pack('vvvvvvV')

      packet = header + trailer + variable_data
      raise ProtocolError, "LOGIN7 header size mismatch (#{header.bytesize + trailer.bytesize})" unless header.bytesize + trailer.bytesize == FIXED_HEADER_SIZE

      packet
    end
  end
end
