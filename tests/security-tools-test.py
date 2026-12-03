import importlib.util
import sqlite3
from contextlib import closing
import tempfile
import unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]

def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/'tools'/'security'/f'{name}.py')
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod

class SecurityToolsTest(unittest.TestCase):
    def test_normalize_preserves_user_and_references(self):
        mod=load('normalize_sqlite')
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'test.db'
            db=sqlite3.connect(path)
            db.executescript('''PRAGMA foreign_keys=ON;
            CREATE TABLE vault_user (id TEXT PRIMARY KEY, must_change_password BOOLEAN NOT NULL DEFAULT FALSE, secret TEXT);
            CREATE TABLE vault_invitation (id TEXT PRIMARY KEY, owner_id TEXT REFERENCES vault_user(id) ON DELETE CASCADE, token_hash TEXT UNIQUE);
            CREATE TABLE vault_contribution (id TEXT PRIMARY KEY, invitation_id TEXT UNIQUE REFERENCES vault_invitation(id) ON DELETE CASCADE);
            INSERT INTO vault_user(id,secret) VALUES('u','ciphertext');
            INSERT INTO vault_invitation VALUES('i','u','t');
            INSERT INTO vault_contribution VALUES('c','i');''')
            db.close(); backup=mod.normalize(path)
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute('SELECT * FROM vault_user').fetchall(), [('u',0,'ciphertext')]); self.assertEqual(db.execute('SELECT * FROM vault_contribution').fetchall(), [('c','i')]); self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(),[]); self.assertEqual(db.execute('PRAGMA table_info(vault_user)').fetchall()[1][4],'0')
            self.assertTrue(backup.is_file())
            # On Windows, renaming fails while a SQLite connection is still open.
            path.rename(path.with_suffix('.closed'))
            backup.rename(backup.with_suffix('.closed'))
    def test_import_range_validation(self):
        mod=load('import_pwned')
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'00000.txt'; data=b'A'*35+b':10\r\n'; p.write_bytes(data); self.assertEqual(mod.read_range(p),data)
            p.write_bytes(b'bad\n'); self.assertRaises(ValueError,mod.read_range,p)
if __name__=='__main__': unittest.main()
