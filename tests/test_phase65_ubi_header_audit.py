import struct
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from phase65_ubi_header_audit import EC_MAGIC, VID_MAGIC, header_result, ubi_crc


class Phase65UbiHeaderTests(unittest.TestCase):
    def make_header(self, magic):
        h = bytearray(64)
        h[:4] = struct.pack(">I", magic)
        h[4:60] = bytes(range(56))
        h[60:64] = struct.pack(">I", ubi_crc(h[:60]))
        return bytes(h)

    def test_ec_header_magic_and_crc(self):
        self.assertTrue(header_result(self.make_header(EC_MAGIC), EC_MAGIC)["valid"])

    def test_vid_magic_is_not_ec_magic(self):
        self.assertFalse(header_result(self.make_header(VID_MAGIC), EC_MAGIC)["valid"])
        self.assertTrue(header_result(self.make_header(VID_MAGIC), VID_MAGIC)["valid"])

    def test_crc_corruption_is_rejected(self):
        h = bytearray(self.make_header(EC_MAGIC))
        h[20] ^= 1
        self.assertFalse(header_result(bytes(h), EC_MAGIC)["crc_match"])


if __name__ == "__main__":
    unittest.main()
