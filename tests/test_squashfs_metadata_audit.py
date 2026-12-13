import importlib.util, lzma, struct, unittest
from pathlib import Path
P=Path(__file__).parents[1]/'scripts'/'squashfs-metadata-diff-audit.py'
spec=importlib.util.spec_from_file_location('sma',P); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

class MetadataAuditTests(unittest.TestCase):
    def test_compressed_control(self):
        payload=b'control-data'; packed=lzma.compress(payload,format=lzma.FORMAT_ALONE); data=struct.pack('<H',len(packed))+packed
        r=m.decode(data,0,len(data)); self.assertEqual(r['status'],'STRUCTURE_VALID'); self.assertEqual(r['output_size'],len(payload))
    def test_uncompressed_block(self):
        data=struct.pack('<H',0x8003)+b'abc'; self.assertEqual(m.decode(data,0,len(data))['status'],'STRUCTURE_VALID')
    def test_truncated_block_rejected(self):
        data=struct.pack('<H',20)+b'abc'; self.assertEqual(m.decode(data,0,len(data))['status'],'HEADER_INVALID')

if __name__=='__main__': unittest.main()
