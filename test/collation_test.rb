# frozen_string_literal: true

require_relative 'test_helper'

class CollationTest < Minitest::Test
  def collation_bytes(info, sort_id = 0)
    [info, sort_id].pack('VC')
  end

  def test_utf8_flag_overrides_lcid
    assert_equal Encoding::UTF_8, PureTds::Collation.encoding_for(collation_bytes(0x0800_0409))
  end

  def test_legacy_sort_ids
    assert_equal Encoding::IBM437, PureTds::Collation.encoding_for(collation_bytes(0x0409, 30))
    assert_equal Encoding::IBM850, PureTds::Collation.encoding_for(collation_bytes(0x0409, 40))
    assert_equal Encoding::Windows_1252, PureTds::Collation.encoding_for(collation_bytes(0x0409, 52))
    assert_equal Encoding::Windows_1251, PureTds::Collation.encoding_for(collation_bytes(0x0419, 106))
    assert_equal Encoding::Windows_31J, PureTds::Collation.encoding_for(collation_bytes(0x0411, 192))
  end

  def test_windows_lcids
    cases = {
      0x0401 => 'Windows-1256',
      0x0404 => 'Big5',
      0x0804 => 'GBK',
      0x040D => 'Windows-1255',
      0x0411 => 'Windows-31J',
      0x0412 => 'CP949',
      0x0419 => 'Windows-1251',
      0x041E => 'Windows-874',
      0x041F => 'Windows-1254',
      0x0415 => 'Windows-1250',
      0x0425 => 'Windows-1257',
      0x042A => 'Windows-1258',
      0x0409 => 'Windows-1252',
    }
    cases.each do |lcid, expected_encoding_name|
      assert_equal Encoding.find(expected_encoding_name),
                   PureTds::Collation.encoding_for(collation_bytes(lcid)),
                   "LCID 0x#{lcid.to_s(16)} should map to #{expected_encoding_name}"
    end
  end

  def test_unknown_collations_raise_protocol_error
    assert_raises(PureTds::ProtocolError) { PureTds::Collation.encoding_for(collation_bytes(0x0000_07FF)) }
    assert_raises(PureTds::ProtocolError) { PureTds::Collation.encoding_for(collation_bytes(0x0409, 255)) }
    assert_raises(PureTds::ProtocolError) { PureTds::Collation.encoding_for(collation_bytes(0x0800_0409, 52)) }
    assert_raises(PureTds::ProtocolError) { PureTds::Collation.encoding_for(collation_bytes(0x0800_07FF)) }
    assert_raises(PureTds::ProtocolError) { PureTds::Collation.encoding_for(nil) }
    assert_raises(PureTds::ProtocolError) { PureTds::Collation.encoding_for("\x00\x01".b) }
  end
end
