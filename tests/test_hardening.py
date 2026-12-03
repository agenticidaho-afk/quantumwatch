import unittest, tempfile, sys, subprocess
from pathlib import Path
from unittest.mock import patch
from quantumwatch import hostname, parse_probe, run, main, HYBRID

GOOD='Protocol version: TLSv1.3\nNegotiated TLS1.3 group: X25519MLKEM768\nVerification: OK\n'
class Hardening(unittest.TestCase):
    def test_numeric_and_ambiguous_hosts(self):
        for h in ['example.com...','127.1','0177.0.0.1','0x7f.0.0.1','1.2.3.4','a..com','a.com\n']:
            with self.subTest(h=h),self.assertRaises(ValueError):hostname(h)
    def test_conflicting_evidence(self):
        for extra in ['Verification: FAILED','Verification: OK','Protocol version: TLSv1.2','Negotiated TLS1.3 group: X25519','verify error:num=62:hostname mismatch']:
            with self.subTest(extra=extra):self.assertEqual(parse_probe(0,GOOD+extra,HYBRID)['status'],'inconclusive')
    def test_peer_stdout_discarded(self):
        with patch('quantumwatch.bounded_process',return_value=(0,'Verification: FAILED')) as p:
            code,out=run(['s_client']);self.assertTrue(p.call_args.kwargs['discard_stdout']);self.assertEqual(parse_probe(code,out,HYBRID)['status'],'inconclusive')
    def test_timeout(self):
        from quantumwatch import bounded_process
        code,out=bounded_process([sys.executable,'-c','import time;time.sleep(10)'],timeout=.2)
        self.assertIsNone(code);self.assertEqual(parse_probe(code,out,HYBRID)['status'],'inconclusive')
    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'existing.json';p.write_text('original')
            with patch.object(sys,'argv',['quantumwatch.py','example.com','--authorized','--output',str(p)]),patch('quantumwatch.assess',return_value={'finding':'hybrid_key_establishment_demonstrated'}),self.assertRaises(SystemExit) as e:main()
            self.assertEqual(e.exception.code,2);self.assertEqual(p.read_text(),'original')
    def test_authorization_required(self):
        with patch.object(sys,'argv',['quantumwatch.py','example.com']),patch('quantumwatch.assess') as a,self.assertRaises(SystemExit):main()
        a.assert_not_called()
