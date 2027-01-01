# frozen_string_literal: true

module PureTds
  # Decodes the 5-byte [MS-TDS] COLLATION structure (4-byte little-endian Info + 1-byte SortId)
  # into a Ruby Encoding for non-Unicode CHAR/VARCHAR/TEXT columns using explicit allowlists.
  module Collation
    UTF8_FLAG = 0x0800_0000
    LCID_MASK = 0x000F_FFFF

    # Legacy SQL Server SortIds from [MS-TDS] 2.2.5.1.2 and SQL Server 2022 sys.fn_helpcollations().
    SORT_ID_ENCODINGS = {
      30 => 'IBM437',
      31 => 'IBM437',
      32 => 'IBM437',
      33 => 'IBM437',
      34 => 'IBM437',
      40 => 'IBM850',
      41 => 'IBM850',
      42 => 'IBM850',
      43 => 'IBM850',
      44 => 'IBM850',
      49 => 'IBM850',
      50 => 'Windows-1252',
      51 => 'Windows-1252',
      52 => 'Windows-1252',
      53 => 'Windows-1252',
      54 => 'Windows-1252',
      55 => 'IBM850',
      56 => 'IBM850',
      57 => 'IBM850',
      58 => 'IBM850',
      59 => 'IBM850',
      60 => 'IBM850',
      61 => 'IBM850',
      71 => 'Windows-1252',
      72 => 'Windows-1252',
      73 => 'Windows-1252',
      74 => 'Windows-1252',
      75 => 'Windows-1252',
      81 => 'Windows-1250',
      82 => 'Windows-1250',
      83 => 'Windows-1250',
      84 => 'Windows-1250',
      85 => 'Windows-1250',
      86 => 'Windows-1250',
      87 => 'Windows-1250',
      88 => 'Windows-1250',
      89 => 'Windows-1250',
      90 => 'Windows-1250',
      91 => 'Windows-1250',
      92 => 'Windows-1250',
      93 => 'Windows-1250',
      94 => 'Windows-1250',
      95 => 'Windows-1250',
      96 => 'Windows-1250',
      97 => 'Windows-1250',
      98 => 'Windows-1250',
      104 => 'Windows-1251',
      105 => 'Windows-1251',
      106 => 'Windows-1251',
      107 => 'Windows-1251',
      108 => 'Windows-1251',
      112 => 'Windows-1253',
      113 => 'Windows-1253',
      114 => 'Windows-1253',
      120 => 'Windows-1253',
      121 => 'Windows-1253',
      122 => 'Windows-1253',
      124 => 'Windows-1253',
      128 => 'Windows-1254',
      129 => 'Windows-1254',
      130 => 'Windows-1254',
      136 => 'Windows-1255',
      137 => 'Windows-1255',
      138 => 'Windows-1255',
      144 => 'Windows-1256',
      145 => 'Windows-1256',
      146 => 'Windows-1256',
      152 => 'Windows-1257',
      153 => 'Windows-1257',
      154 => 'Windows-1257',
      155 => 'Windows-1257',
      156 => 'Windows-1257',
      157 => 'Windows-1257',
      158 => 'Windows-1257',
      159 => 'Windows-1257',
      160 => 'Windows-1257',
      183 => 'Windows-1252',
      184 => 'Windows-1252',
      185 => 'Windows-1252',
      186 => 'Windows-1252',
      192 => 'Windows-31J',
      193 => 'Windows-31J',
      194 => 'CP949',
      195 => 'CP949',
      196 => 'Big5',
      197 => 'Big5',
      198 => 'GBK',
      199 => 'GBK',
      200 => 'Windows-31J',
      201 => 'CP949',
      202 => 'Big5',
      203 => 'GBK',
      204 => 'Windows-874',
      205 => 'Windows-874',
      206 => 'Windows-874',
      210 => 'Windows-1252',
      211 => 'Windows-1252',
      212 => 'Windows-1252',
      213 => 'Windows-1252',
      214 => 'Windows-1252',
      215 => 'Windows-1252',
      216 => 'Windows-1252',
      217 => 'Windows-1252',
      218 => 'Windows-1252',
      219 => 'Windows-1252',
    }.freeze

    # Full SQL Server 2022 + [MS-LCID] 20-bit LCID -> Ruby Encoding allowlist.
    LCID_ENCODINGS = {
      # Raw/unspecified LCID (e.g., certain server-synthesized literal/system expressions)
      0x00000 => 'US-ASCII',

      # Unicode-only SQL Server 2022 collations (CodePage = 0 for non-UTF-8 VARCHAR)
      0x00439 => 'US-ASCII', # Hindi
      0x0043A => 'US-ASCII', # Maltese
      0x00445 => 'US-ASCII', # Bengali
      0x0044D => 'US-ASCII', # Assamese
      0x00451 => 'US-ASCII', # Tibetan
      0x00453 => 'US-ASCII', # Khmer
      0x00454 => 'US-ASCII', # Lao
      0x0045A => 'US-ASCII', # Syriac
      0x00461 => 'US-ASCII', # Nepali
      0x00463 => 'US-ASCII', # Pashto
      0x00465 => 'US-ASCII', # Divehi
      0x00481 => 'US-ASCII', # Maori

      # CodePage 874 (Thai)
      0x0041E => 'Windows-874',

      # CodePage 932 (Japanese)
      0x00411 => 'Windows-31J',
      0x10411 => 'Windows-31J',
      0x40411 => 'Windows-31J',

      # CodePage 936 (Chinese Simplified)
      0x00804 => 'GBK',
      0x01004 => 'GBK',
      0x20804 => 'GBK',

      # CodePage 949 (Korean)
      0x00412 => 'CP949',

      # CodePage 950 (Chinese Traditional)
      0x00404 => 'Big5',
      0x00C04 => 'Big5',
      0x01404 => 'Big5',
      0x21404 => 'Big5',
      0x30404 => 'Big5',

      # CodePage 1250 (Central European)
      0x00405 => 'Windows-1250', # Czech
      0x0040E => 'Windows-1250', # Hungarian
      0x1040E => 'Windows-1250', # Hungarian technical
      0x00415 => 'Windows-1250', # Polish
      0x00418 => 'Windows-1250', # Romanian
      0x0041A => 'Windows-1250', # Croatian
      0x0041B => 'Windows-1250', # Slovak
      0x0041C => 'Windows-1250', # Albanian
      0x00424 => 'Windows-1250', # Slovenian
      0x00442 => 'Windows-1250', # Turkmen
      0x0081A => 'Windows-1250', # Serbian (Latin)
      0x0141A => 'Windows-1250', # Bosnian (Latin)

      # CodePage 1251 (Cyrillic)
      0x00402 => 'Windows-1251', # Bulgarian
      0x00419 => 'Windows-1251', # Russian
      0x00422 => 'Windows-1251', # Ukrainian
      0x00423 => 'Windows-1251', # Belarusian
      0x0042F => 'Windows-1251', # Macedonian
      0x0043F => 'Windows-1251', # Kazakh
      0x00440 => 'Windows-1251', # Kyrgyz
      0x00444 => 'Windows-1251', # Tatar
      0x00450 => 'Windows-1251', # Mongolian (Cyrillic)
      0x0046D => 'Windows-1251', # Bashkir
      0x00485 => 'Windows-1251', # Yakut
      0x0082C => 'Windows-1251', # Azeri (Cyrillic)
      0x00843 => 'Windows-1251', # Uzbek (Cyrillic)
      0x00C1A => 'Windows-1251', # Serbian (Cyrillic)
      0x0201A => 'Windows-1251', # Bosnian (Cyrillic)

      # CodePage 1252 (Western European)
      0x00406 => 'Windows-1252', # Danish
      0x00407 => 'Windows-1252', # German
      0x10407 => 'Windows-1252', # German phone book
      0x00409 => 'Windows-1252', # English (US)
      0x00809 => 'Windows-1252', # English (UK)
      0x00C09 => 'Windows-1252', # English (AU)
      0x01009 => 'Windows-1252', # English (CA)
      0x01409 => 'Windows-1252', # English (NZ)
      0x01809 => 'Windows-1252', # English (IE)
      0x0040A => 'Windows-1252', # Spanish (traditional)
      0x0080A => 'Windows-1252', # Spanish (MX)
      0x00C0A => 'Windows-1252', # Spanish (modern)
      0x0040B => 'Windows-1252', # Finnish
      0x0040C => 'Windows-1252', # French
      0x0080C => 'Windows-1252', # French (BE)
      0x00C0C => 'Windows-1252', # French (CA)
      0x0100C => 'Windows-1252', # French (CH)
      0x0040F => 'Windows-1252', # Icelandic
      0x00410 => 'Windows-1252', # Italian
      0x00810 => 'Windows-1252', # Italian (CH)
      0x00413 => 'Windows-1252', # Dutch
      0x00813 => 'Windows-1252', # Dutch (BE)
      0x00414 => 'Windows-1252', # Norwegian (Bokmal)
      0x00814 => 'Windows-1252', # Norwegian (Nynorsk)
      0x00416 => 'Windows-1252', # Portuguese (BR)
      0x00816 => 'Windows-1252', # Portuguese (PT)
      0x00417 => 'Windows-1252', # Romansh
      0x0041D => 'Windows-1252', # Swedish
      0x0081D => 'Windows-1252', # Swedish (FI)
      0x00421 => 'Windows-1252', # Indonesian
      0x0042D => 'Windows-1252', # Basque
      0x0042E => 'Windows-1252', # Upper Sorbian
      0x00436 => 'Windows-1252', # Afrikaans
      0x0043B => 'Windows-1252', # Sami (Northern)
      0x0043E => 'Windows-1252', # Malay
      0x00452 => 'Windows-1252', # Welsh
      0x00462 => 'Windows-1252', # Frisian
      0x00468 => 'Windows-1252', # Hausa
      0x0047A => 'Windows-1252', # Mapudungun
      0x0047C => 'Windows-1252', # Mohawk
      0x0047E => 'Windows-1252', # Breton
      0x00483 => 'Windows-1252', # Corsican
      0x0083B => 'Windows-1252', # Sami (Northern, SE)
      0x0085F => 'Windows-1252', # Tamazight (Latin)
      0x10437 => 'Windows-1252', # Georgian modern sort

      # CodePage 1253 (Greek)
      0x00408 => 'Windows-1253',

      # CodePage 1254 (Turkish)
      0x0041F => 'Windows-1254', # Turkish
      0x0042C => 'Windows-1254', # Azeri (Latin)
      0x00443 => 'Windows-1254', # Uzbek (Latin)

      # CodePage 1255 (Hebrew)
      0x0040D => 'Windows-1255',

      # CodePage 1256 (Arabic)
      0x00401 => 'Windows-1256', # Arabic (SA)
      0x00801 => 'Windows-1256', # Arabic (IQ)
      0x00C01 => 'Windows-1256', # Arabic (EG)
      0x01001 => 'Windows-1256', # Arabic (LY)
      0x01401 => 'Windows-1256', # Arabic (DZ)
      0x01801 => 'Windows-1256', # Arabic (MA)
      0x01C01 => 'Windows-1256', # Arabic (TN)
      0x02001 => 'Windows-1256', # Arabic (OM)
      0x02401 => 'Windows-1256', # Arabic (YE)
      0x02801 => 'Windows-1256', # Arabic (SY)
      0x02C01 => 'Windows-1256', # Arabic (JO)
      0x03001 => 'Windows-1256', # Arabic (LB)
      0x03401 => 'Windows-1256', # Arabic (KW)
      0x03801 => 'Windows-1256', # Arabic (AE)
      0x03C01 => 'Windows-1256', # Arabic (BH)
      0x04001 => 'Windows-1256', # Arabic (QA)
      0x00420 => 'Windows-1256', # Urdu
      0x00429 => 'Windows-1256', # Persian
      0x00480 => 'Windows-1256', # Uyghur
      0x0048C => 'Windows-1256', # Dari

      # CodePage 1257 (Baltic)
      0x00425 => 'Windows-1257', # Estonian
      0x00426 => 'Windows-1257', # Latvian
      0x00427 => 'Windows-1257', # Lithuanian

      # CodePage 1258 (Vietnamese)
      0x0042A => 'Windows-1258',
    }.freeze

    DEFAULT_ENCODING = Encoding::WINDOWS_1252

    module_function

    def encoding_for(collation_bytes)
      unless collation_bytes.is_a?(String) && collation_bytes.bytesize == 5
        raise ProtocolError, 'TDS collation must be 5 bytes'
      end

      info, sort_id = collation_bytes.unpack('VC')
      lcid = info & LCID_MASK

      if (info & UTF8_FLAG) != 0
        unless sort_id.zero?
          raise ProtocolError, "Unsupported UTF-8 TDS collation with non-zero SortId #{sort_id}"
        end
        unless LCID_ENCODINGS.key?(lcid)
          raise ProtocolError, "Unsupported TDS collation LCID 0x#{lcid.to_s(16)}"
        end

        return Encoding::UTF_8
      end

      if sort_id != 0
        encoding_name = SORT_ID_ENCODINGS.fetch(sort_id) do
          raise ProtocolError, "Unsupported TDS collation SortId #{sort_id}"
        end
        return Encoding.find(encoding_name)
      end

      encoding_name = LCID_ENCODINGS.fetch(lcid) do
        raise ProtocolError, "Unsupported TDS collation LCID 0x#{lcid.to_s(16)}"
      end
      Encoding.find(encoding_name)
    end
  end
end
