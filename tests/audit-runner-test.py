"""Tests shell orchestration with a fake generator and fake mail command; no email sent."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

@unittest.skipUnless(shutil.which('php') and shutil.which('flock'), 'PHP CLI and flock required')
class AuditRunnerTest(unittest.TestCase):
    def run_case(self, generator, expected_status, expected_generator, expected_composer):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root/'tools/security').mkdir(parents=True)
            (root/'bin').mkdir()
            shutil.copyfile(ROOT/'tools/security/run-audit.sh',root/'tools/security/run-audit.sh')
            (root/'tools/security/audit.py').write_text(generator)
            (root/'bin/console').write_text('''<?php
$r=json_decode(file_get_contents($argv[2]),true,32,JSON_THROW_ON_ERROR);
if(!in_array('--send',$argv,true)||($r['scope']??null)!=='production')exit(8);
file_put_contents('captured.json',json_encode($r,JSON_THROW_ON_ERROR));
exit(0);
''')
            result = subprocess.run(['sh','tools/security/run-audit.sh'],cwd=root,capture_output=True,text=True,timeout=20)
            self.assertEqual(result.returncode,expected_status,result.stderr)
            captured=json.loads((root/'captured.json').read_text())
            self.assertEqual(captured['checks']['generator'],expected_generator)
            self.assertEqual(captured['checks'].get('composer'),expected_composer)
            self.assertEqual(captured['advisories'],[])
            self.assertFalse(any((root/'var').glob('*.json')))
    def test_crashed_generator_sends_error(self):
        self.run_case('raise RuntimeError("synthetic failure")',1,'ERROR',None)
    def test_failed_checks_still_send_fresh_report(self):
        self.run_case('''import json,sys
from datetime import datetime,timezone
from pathlib import Path
Path(sys.argv[-1]).write_text(json.dumps({'schema':1,'scope':'production','date':datetime.now(timezone.utc).isoformat(),'checks':{'generator':'PASS','composer':'FAIL'},'advisories':[]}))
sys.exit(1)
''',1,'PASS','FAIL')
    def test_successful_checks_send_report(self):
        self.run_case('''import json,sys
from datetime import datetime,timezone
from pathlib import Path
Path(sys.argv[-1]).write_text(json.dumps({'schema':1,'scope':'production','date':datetime.now(timezone.utc).isoformat(),'checks':{'generator':'PASS','composer':'PASS'},'advisories':[]}))
''',0,'PASS','PASS')
if __name__=='__main__': unittest.main()
