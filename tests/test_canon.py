"""RFC 8785 canonical bytes, checked against the RFC's own examples."""
import struct

import pytest

from vatkit.canon import CanonicalizationError, canonical_bytes, parse_json

# RFC 8785 Appendix B: IEEE 754 bit patterns and their required serializations.
APPENDIX_B = {
    "0000000000000000": "0", "8000000000000000": "0", "0000000000000001": "5e-324",
    "8000000000000001": "-5e-324", "7fefffffffffffff": "1.7976931348623157e+308",
    "4340000000000000": "9007199254740992", "4430000000000000": "295147905179352830000",
    "44b52d02c7e14af5": "9.999999999999997e+22", "44b52d02c7e14af6": "1e+23",
    "444b1ae4d6e2ef50": "1e+21", "3eb0c6f7a0b5ed8d": "0.000001",
    "41b3de4355555553": "333333333.3333332", "becbf647612f3696": "-0.0000033333333333333333",
    "43143ff3c1cb0959": "1424953923781206.2",
}


@pytest.mark.parametrize("bits,expected", APPENDIX_B.items())
def test_number_serialization_matches_rfc8785_appendix_b(bits, expected):
    assert canonical_bytes(struct.unpack(">d", bytes.fromhex(bits))[0]) == expected.encode()


def test_rfc8785_section_3_2_2_example():
    # The RFC's input string: euro, "$", U+000F, newline, "A'B", quote, backslash,
    # backslash, quote, slash.
    string = chr(0x20AC) + "$" + chr(0x0F) + chr(0x0A) + "A'B" + chr(0x22) + chr(0x5C) * 2 + chr(0x22) + "/"
    value = {"numbers": [333333333.33333329, 1e30, 4.50, 2e-3, 0.000000000000000000000000001],
             "string": string, "literals": [None, True, False]}
    expected_string = (chr(0x20AC) + "$" + chr(0x5C) + "u000f" + chr(0x5C) + "nA'B"
                       + (chr(0x5C) + chr(0x22)) + (chr(0x5C) * 4) + (chr(0x5C) + chr(0x22)) + "/")
    assert canonical_bytes(value) == (
        '{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
        '"string":"' + expected_string + '"}').encode()


def test_members_sort_by_utf16_code_units_not_code_points():
    # U+1F600 encodes as surrogates D83D DE00, which sort before U+FB33 in UTF-16.
    assert canonical_bytes({"דּ": 1, "\U0001F600": 2}) == '{"\U0001F600":2,"דּ":1}'.encode()


@pytest.mark.parametrize("value", [float("nan"), float("inf"), 2**53, -(2**53), "\ud800",
                                   {1: 2}, (1, 2), b"bytes", {1.5}])
def test_values_outside_the_json_model_are_rejected(value):
    with pytest.raises(CanonicalizationError):
        canonical_bytes(value)


@pytest.mark.parametrize("raw", ['{"a":1,"a":1}', '[NaN]', '[Infinity]'])
def test_parser_rejects_duplicates_and_non_json_constants(raw):
    with pytest.raises(ValueError):
        parse_json(raw)
