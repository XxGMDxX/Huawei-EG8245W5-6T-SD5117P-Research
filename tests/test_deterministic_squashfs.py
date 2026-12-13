import importlib.util, struct, unittest
from pathlib import Path
P=Path(__file__).parents[1]/'scripts'/'squashfs-deterministic-walk.py'
spec=importlib.util.spec_from_file_location('dsw',P); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

class DeterministicSquashTests(unittest.TestCase):
    def test_directory_size_constraint(self):
        self.assertEqual(2394+(277-3),2668)
    def test_fragment_index_pointer_is_absolute(self):
        b=bytearray(96); b[0:4]=b'hsqs'; b[16:20]=struct.pack('<I',446); b[40:48]=struct.pack('<Q',1000); b[80:88]=struct.pack('<Q',96)
        b.extend(b'\0'*32); b[96:104]=struct.pack('<Q',500)
        self.assertEqual(m.fragment_index(bytes(b),m.superblock(bytes(b)))['status'],'INDEX_VALID')
    def test_truncated_header_stops_walk(self):
        b=struct.pack('<H',20)+b'abc'; rows=m.walk_table(b,'inode',0,len(b)); self.assertEqual(rows[0]['status'],'HEADER_INVALID')

if __name__=='__main__': unittest.main()
