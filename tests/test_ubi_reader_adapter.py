import importlib.util, tempfile, os, unittest
from pathlib import Path
P=Path(__file__).parents[1]/'scripts'/'compare-ubi-reader.py'; sp=importlib.util.spec_from_file_location('ur',P); m=importlib.util.module_from_spec(sp); sp.loader.exec_module(m)
class UbiReaderAdapterTests(unittest.TestCase):
    def test_non_ubi_image_is_empty_not_fatal(self):
        fd,n=tempfile.mkstemp(); os.close(fd)
        try:
            Path(n).write_bytes(b'\0'*(m.PEB*2)); r=m.scan(n); self.assertEqual(r['summary']['ec_or_vid_candidates'],0); self.assertEqual(r['errors'],[])
        finally: Path(n).unlink(missing_ok=True)
if __name__=='__main__': unittest.main()
