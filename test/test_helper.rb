# frozen_string_literal: true

require 'minitest/autorun'
require 'pure_tds'

# Lightweight in-memory reader matching the PacketIo interface for decoding tests.
class BinaryPacketReader
  def initialize(bytes)
    @bytes = bytes.b
    @offset = 0
  end

  def read_byte
    raise PureTds::ConnectionError, 'Unexpected EOF' if @offset >= @bytes.bytesize

    byte = @bytes.getbyte(@offset)
    @offset += 1
    byte
  end

  def read_bytes(length)
    raise PureTds::ProtocolError, "Negative length #{length}" if length < 0
    raise PureTds::ConnectionError, 'Unexpected EOF' if @offset + length > @bytes.bytesize

    slice = @bytes.byteslice(@offset, length)
    @offset += length
    slice
  end

  def read_uint16_le
    read_bytes(2).unpack1('v')
  end

  def read_int16_le
    read_bytes(2).unpack1('s<')
  end

  def read_uint32_le
    read_bytes(4).unpack1('V')
  end

  def read_int32_le
    read_bytes(4).unpack1('l<')
  end

  def read_uint64_le
    read_bytes(8).unpack1('Q<')
  end

  def read_int64_le
    read_bytes(8).unpack1('q<')
  end

  def read_float32_le
    read_bytes(4).unpack1('e')
  end

  def read_float64_le
    read_bytes(8).unpack1('E')
  end

  def read_b_varchar
    char_count = read_byte
    return ''.encode(Encoding::UTF_8) if char_count.zero?

    read_bytes(char_count * 2).force_encoding(Encoding::UTF_16LE).encode(Encoding::UTF_8)
  end

  def read_us_varchar
    char_count = read_uint16_le
    return ''.encode(Encoding::UTF_8) if char_count.zero?

    read_bytes(char_count * 2).force_encoding(Encoding::UTF_16LE).encode(Encoding::UTF_8)
  end
end
