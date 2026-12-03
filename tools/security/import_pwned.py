"""Import validated HIBP range files, committed in batches. No credentials in arguments.
Run through a trusted connection (SSH tunnel or verified TLS). Requires psycopg 3.
"""
import argparse
import getpass
import os
import re
from pathlib import Path

ROW = re.compile(rb'[0-9A-Fa-f]{35}:[0-9]{1,15}')
PREFIX = re.compile(r'[0-9A-F]{5}')
TOTAL = 16 ** 5


def read_range(path):
    with path.open('rb') as handle:
        data = handle.read(2_000_001)
    if not data or len(data) > 2_000_000 or not all(ROW.fullmatch(row) for row in data.splitlines()):
        raise ValueError(f'Invalid range: {path.name}')
    return data


def main():
    import psycopg
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=15432)
    parser.add_argument('--database', required=True)
    parser.add_argument('--user', required=True)
    parser.add_argument('--sslmode', choices=['verify-full', 'disable'], default='verify-full')
    parser.add_argument('--refresh', action='store_true', help='Replace existing ranges; disables lookups until completed')
    args = parser.parse_args()
    if args.sslmode == 'disable' and args.host not in ('127.0.0.1', 'localhost', '::1'):
        parser.error('Unencrypted connections are allowed only through a local SSH tunnel.')
    files = {}
    with os.scandir(args.directory) as entries:
        for entry in entries:
            if not entry.is_file(follow_symlinks=False) or not entry.name.lower().endswith('.txt'):
                continue
            prefix = entry.name[:-4].upper()
            if PREFIX.fullmatch(prefix):
                if prefix in files:
                    raise ValueError('Duplicate prefix: ' + prefix)
                files[prefix] = Path(entry.path)
    if len(files) != TOTAL:
        raise SystemExit(f'Incomplete source: {len(files)}/{TOTAL}')
    password = getpass.getpass('PostgreSQL password: ')
    with psycopg.connect(host=args.host, port=args.port, dbname=args.database, user=args.user,
                         password=password, sslmode=args.sslmode, connect_timeout=15) as conn:
        with conn.cursor() as cur:
            cur.execute('SELECT pg_try_advisory_lock(928340123)')
            if not cur.fetchone()[0]:
                raise SystemExit('Another import is running')
            cur.execute('SELECT prefix FROM pwned.ranges')
            existing = {row[0] for row in cur}
            cur.execute('UPDATE pwned.status SET ready=FALSE, completed_at=NULL WHERE id=1')
            if cur.rowcount != 1:
                raise RuntimeError('Missing status row; apply migration first')
            conn.commit()
            pending = sorted(files if args.refresh else files.keys() - existing)
            cur.execute('CREATE TEMP TABLE pwned_batch (prefix VARCHAR(5), hashes BYTEA) ON COMMIT DELETE ROWS')
            conn.commit()
            for offset in range(0, len(pending), 256):
                batch = pending[offset:offset+256]
                with cur.copy('COPY pwned_batch (prefix, hashes) FROM STDIN') as copy:
                    for prefix in batch:
                        copy.write_row((prefix, read_range(files[prefix])))
                cur.execute('INSERT INTO pwned.ranges (prefix, hashes) SELECT prefix, hashes FROM pwned_batch ON CONFLICT (prefix) DO UPDATE SET hashes=EXCLUDED.hashes, updated_at=NOW()')
                conn.commit()
                if offset % 4096 == 0 or offset + len(batch) == len(pending):
                    print(f'{offset + len(batch)}/{len(pending)} imported', flush=True)
            cur.execute('SELECT count(*) FROM pwned.ranges')
            if cur.fetchone()[0] != TOTAL:
                raise RuntimeError('Incomplete database corpus')
            cur.execute('UPDATE pwned.status SET ready=TRUE, completed_at=NOW() WHERE id=1')
            conn.commit()
            print('Corpus ready:', TOTAL)


if __name__ == '__main__':
    main()
