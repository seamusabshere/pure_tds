# frozen_string_literal: true

module PureTds
  # Builds and parses [MS-TDS] 2.2.6.5 PRELOGIN payloads (packet type 0x12).
  module Prelogin
    PACKET_TYPE = 0x12

    OPTION_VERSION = 0x00
    OPTION_ENCRYPTION = 0x01
    OPTION_INSTOPT = 0x02
    OPTION_THREADID = 0x03
    OPTION_MARS = 0x04
    OPTION_TRACEID = 0x05
    OPTION_FEDAUTHREQUIRED = 0x06
    OPTION_NONCEOPT = 0x07
    OPTION_TERMINATOR = 0xFF

    ALLOWED_OPTIONS = [
      OPTION_VERSION,
      OPTION_ENCRYPTION,
      OPTION_INSTOPT,
      OPTION_THREADID,
      OPTION_MARS,
      OPTION_TRACEID,
      OPTION_FEDAUTHREQUIRED,
      OPTION_NONCEOPT,
    ].freeze

    ENCRYPT_OFF = 0x00
    ENCRYPT_ON = 0x01
    ENCRYPT_NOT_SUP = 0x02
    ENCRYPT_REQ = 0x03

    ALLOWED_ENCRYPTION_VALUES = [
      ENCRYPT_OFF,
      ENCRYPT_ON,
      ENCRYPT_NOT_SUP,
      ENCRYPT_REQ,
    ].freeze

    FIXED_OPTION_LENGTHS = {
      OPTION_VERSION => 6,
      OPTION_ENCRYPTION => 1,
      OPTION_MARS => 1,
      OPTION_FEDAUTHREQUIRED => 1,
    }.freeze

    module_function

    def build(encryption: ENCRYPT_OFF, instance_name: '', mars: false, thread_id: Process.pid)
      unless ALLOWED_ENCRYPTION_VALUES.include?(encryption)
        raise ArgumentError, "Unsupported PRELOGIN encryption flag #{encryption.inspect}"
      end

      options = [
        [OPTION_VERSION, [16, 0, 0, 0, 0].pack('CCCCn')],
        [OPTION_ENCRYPTION, [encryption].pack('C')],
        [OPTION_INSTOPT, "#{instance_name.encode(Encoding::ASCII)}\x00".b],
        [OPTION_THREADID, [thread_id & 0xFFFF_FFFF].pack('N')],
        [OPTION_MARS, [mars ? 1 : 0].pack('C')],
      ]

      header_length = options.length * 5 + 1
      header = String.new(encoding: Encoding::BINARY)
      data = String.new(encoding: Encoding::BINARY)
      offset = header_length

      options.each do |option_token, option_payload|
        header << [option_token, offset, option_payload.bytesize].pack('Cnn')
        data << option_payload
        offset += option_payload.bytesize
      end
      header << [OPTION_TERMINATOR].pack('C')
      header << data
    end

    def parse(payload)
      raise ProtocolError, 'PRELOGIN payload is empty' if payload.nil? || payload.empty?

      descriptors = []
      cursor = 0
      loop do
        raise ProtocolError, 'truncated PRELOGIN option header' if cursor >= payload.bytesize

        token = payload.getbyte(cursor)
        cursor += 1
        break if token == OPTION_TERMINATOR

        unless ALLOWED_OPTIONS.include?(token)
          raise ProtocolError, "Unknown PRELOGIN option token 0x#{token.to_s(16)}"
        end

        if cursor + 4 > payload.bytesize
          raise ProtocolError, 'truncated PRELOGIN option descriptor'
        end

        offset, length = payload.unpack('nn', offset: cursor)
        cursor += 4
        descriptors << [token, offset, length]
      end

      header_end = cursor
      options = {}
      descriptors.each do |token, offset, length|
        if options.key?(token)
          message =
            if token == OPTION_ENCRYPTION
              'Duplicate ENCRYPTION option in PRELOGIN response'
            else
              "Duplicate PRELOGIN option 0x#{token.to_s(16)} in PRELOGIN response"
            end
          raise ProtocolError, message
        end

        expected_length = FIXED_OPTION_LENGTHS[token]
        if expected_length && length != expected_length
          message =
            if token == OPTION_ENCRYPTION
              'Malformed ENCRYPTION option in PRELOGIN response'
            else
              "Malformed PRELOGIN option 0x#{token.to_s(16)} length #{length} (expected #{expected_length})"
            end
          raise ProtocolError, message
        end

        if offset < header_end || offset + length > payload.bytesize
          message =
            if token == OPTION_ENCRYPTION
              'Malformed ENCRYPTION option in PRELOGIN response'
            else
              "PRELOGIN option 0x#{token.to_s(16)} out of bounds (#{offset}+#{length} > #{payload.bytesize})"
            end
          raise ProtocolError, message
        end

        options[token] = payload.byteslice(offset, length)
      end

      encryption = options[OPTION_ENCRYPTION]&.getbyte(0)
      {
        version: options[OPTION_VERSION],
        encryption: encryption,
        instance_option: options[OPTION_INSTOPT],
        mars: options[OPTION_MARS]&.getbyte(0),
        fed_auth_required: options[OPTION_FEDAUTHREQUIRED]&.getbyte(0),
        raw_options: options,
      }
    end
  end
end
