import importlib.util, os, tempfile, unittest
from pathlib import Path
P=Path(__file__).parents[1]/'scripts'/'analyze-uboot-arm.py'
sp=importlib.util.spec_from_file_location('ua',P); m=importlib.util.module_from_spec(sp); sp.loader.exec_module(m)

class UBootArmTests(unittest.TestCase):
    def test_arm_vector_has_common_base_candidate(self):
        fd,name=tempfile.mkstemp(); os.close(fd)
        try:
            b=bytearray(0x500); b[:4]=bytes.fromhex('150000ea')
            for i,o in enumerate(range(0x20,0x40,4)):
                b[o:o+4]=(0x81f00460+i*0x60).to_bytes(4,'little')
            Path(name).write_bytes(b)
            out=m.inspect(name, count=2)
            self.assertEqual(out['first_instructions'][0]['mnemonic'],'b')
            self.assertIn('0x81f00000',out['common_vector_base_candidates'])
        finally: Path(name).unlink(missing_ok=True)

    def test_inspection_reports_hash_and_no_runtime_claim(self):
        fd,name=tempfile.mkstemp(); os.close(fd)
        try:
            Path(name).write_bytes(bytes.fromhex('150000ea 0000a0e3'))
            out=m.inspect(name, count=2)
            self.assertEqual(out['size'],8)
            self.assertIn('sha256',out)
            self.assertIn('not inferred',out['interpretation'].lower())
        finally: Path(name).unlink(missing_ok=True)

if __name__=='__main__': unittest.main()
