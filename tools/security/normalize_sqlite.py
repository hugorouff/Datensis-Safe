"""Local SQLite maintenance only. Stop Symfony and every writer before running.
Creates a verified SQLite backup, normalizes one boolean default and adds the two
explicit unique indexes. No changes to PostgreSQL, no schema:update --force.
"""
import argparse
from contextlib import closing
import os
import re
import sqlite3
from datetime import datetime
from pathlib import Path


def normalize(path: Path):
    path = path.resolve(strict=True)
    backup = path.with_name(path.name + '.before-schema-' + datetime.now().strftime('%Y%m%d-%H%M%S-%f') + '.backup')
    with closing(sqlite3.connect(path.as_uri() + '?mode=rw', uri=True, timeout=5)) as db:
        if db.execute('PRAGMA integrity_check').fetchall() != [('ok',)] or db.execute('PRAGMA foreign_key_check').fetchall():
            raise RuntimeError('Source integrity failed')
        version = db.execute('PRAGMA data_version').fetchone()[0]
        fd = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        with closing(sqlite3.connect(backup)) as target:
            db.backup(target)
            if target.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
                raise RuntimeError('Backup integrity failed')
        print('Backup:', backup, flush=True)
        db.execute('PRAGMA foreign_keys=OFF')
        db.execute('PRAGMA legacy_alter_table=ON')
        db.execute('BEGIN IMMEDIATE')
        try:
            if db.execute('PRAGMA data_version').fetchone()[0] != version:
                raise RuntimeError('Concurrent writer detected; stop all applications')
            tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
            quote = lambda name: '"' + name.replace('"','""') + '"'
            before = {name: db.execute('SELECT COUNT(*) FROM '+quote(name)).fetchone()[0] for name in tables}
            sql = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='vault_user'").fetchone()[0]
            default = next(r[4] for r in db.execute('PRAGMA table_info(vault_user)') if r[1]=='must_change_password')
            if str(default).upper() == 'FALSE':
                # Refuse an unexpected declaration instead of guessing or rewriting sqlite_master.
                pattern = r'(?i)(\bmust_change_password\s+BOOLEAN\s+(?:NOT NULL\s+)?DEFAULT\s+)FALSE\b'
                sql, changed = re.subn(pattern, r'\g<1>0', sql)
                if changed != 1:
                    raise RuntimeError('Unexpected boolean declaration')
                sql, changed = re.subn(r'(?i)^CREATE TABLE\s+(?:"vault_user"|vault_user)(?=\s*\()', 'CREATE TABLE vault_user__safe_new', sql, count=1)
                if changed != 1 or 'vault_user__safe_new' in tables:
                    raise RuntimeError('Unexpected table declaration')
                objects = [r[0] for r in db.execute("SELECT sql FROM sqlite_master WHERE tbl_name='vault_user' AND type IN ('index','trigger') AND sql IS NOT NULL ORDER BY type")]
                columns = ','.join(quote(r[1]) for r in db.execute('PRAGMA table_info(vault_user)'))
                db.execute(sql)
                db.execute(f'INSERT INTO vault_user__safe_new ({columns}) SELECT {columns} FROM vault_user')
                # Verify equality in both directions before dropping the original.
                for a,b in [('vault_user','vault_user__safe_new'),('vault_user__safe_new','vault_user')]:
                    if db.execute(f'SELECT EXISTS(SELECT {columns} FROM {a} EXCEPT SELECT {columns} FROM {b})').fetchone()[0]:
                        raise RuntimeError('Data mismatch')
                db.execute('DROP TABLE vault_user')
                db.execute('ALTER TABLE vault_user__safe_new RENAME TO vault_user')
                for statement in objects:
                    db.execute(statement)
            elif str(default) != '0':
                raise RuntimeError('Unexpected default: no change')
            db.execute('CREATE UNIQUE INDEX IF NOT EXISTS UNIQ_BA61FFA5A35D7AF0 ON vault_contribution (invitation_id)')
            db.execute('CREATE UNIQUE INDEX IF NOT EXISTS UNIQ_BF912B93B3BC57DA ON vault_invitation (token_hash)')
            after = {name: db.execute('SELECT COUNT(*) FROM '+quote(name)).fetchone()[0] for name in tables}
            if before != after or db.execute('PRAGMA foreign_key_check').fetchall() or db.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
                raise RuntimeError('Post-copy validation failed')
            db.commit()
            db.execute('PRAGMA foreign_keys=ON')
            print('SQLite normalization complete. All table row counts preserved.')
        except BaseException:
            db.rollback()
            raise
    return backup


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('database', type=Path)
    parser.add_argument('--maintenance-confirmed', action='store_true', required=True)
    normalize(parser.parse_args().database)
