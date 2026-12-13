import importlib.util
import unittest

P = __import__('pathlib').Path(__file__).parents[1] / 'scripts' / 'reconstruct-ubi-volume-v2.py'
spec = importlib.util.spec_from_file_location('ubi_v2', P)
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)


def c(peb=1, sq=1, copy=0, dsize=0, dcrc=0, ec=True, vid=True):
    return {'peb_index': peb, 'peb_offset': peb * m.PEB_SIZE, 'sqnum': sq,
            'copy_flag': copy, 'data_size': dsize, 'data_crc': dcrc,
            'data_offset': m.DATA_OFFSET_DEFAULT, 'ec_crc_valid': ec,
            'vid_crc_valid': vid}


class UbiSelectorTests(unittest.TestCase):
    def test_single_valid(self):
        r = m.select_candidates([c()]); self.assertEqual(r['status'], 'selected_unique')
    def test_newer_without_copy_wins(self):
        r = m.select_candidates([c(1, 10), c(2, 11)]); self.assertEqual(r['selected']['peb_index'], 2)
        self.assertEqual(r['status'], 'selected_newer_no_copy')
    def test_copy_crc_valid_wins(self):
        data = b'abc'; crc = m.kernel_crc32(data)
        x, y = c(1, 10), c(2, 11, 1, len(data), crc)
        raw = bytearray(3*m.PEB_SIZE); raw[y['peb_offset']+m.DATA_OFFSET_DEFAULT:y['peb_offset']+m.DATA_OFFSET_DEFAULT+3] = data
        r = m.select_candidates([x, y], bytes(raw)); self.assertEqual(r['status'], 'selected_newer_copy_crc_valid')
    def test_copy_crc_bad_reverts_to_old(self):
        x, y = c(1, 10), c(2, 11, 1, 3, 0x12345678)
        raw = bytes(3*m.PEB_SIZE)
        r = m.select_candidates([x, y], raw); self.assertEqual(r['status'], 'selected_older_newer_copy_crc_bad')
        self.assertEqual(r['selected']['peb_index'], 1)
    def test_invalid_headers_ignored(self):
        r = m.select_candidates([c(ec=False), c(2, 2, vid=False)]); self.assertEqual(r['status'], 'missing')
    def test_equal_nonzero_is_error(self):
        r = m.select_candidates([c(1, 7), c(2, 7)]); self.assertEqual(r['status'], 'ambiguous_equal_sqnum')
    def test_equal_zero_is_ambiguous(self):
        r = m.select_candidates([c(1, 0), c(2, 0)]); self.assertEqual(r['status'], 'ambiguous_legacy_zero_sqnum')
    def test_incomplete_data_is_not_accepted(self):
        x, y = c(1, 10), c(2, 11, 1, 100, 0x1234)
        r = m.select_candidates([x, y], bytes(2*m.PEB_SIZE)); self.assertEqual(r['status'], 'undecidable_newer_copy_crc')


if __name__ == '__main__': unittest.main()
