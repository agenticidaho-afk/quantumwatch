"""Real negative TLS authentication tests, confined to loopback."""
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from quantumwatch import run, parse_probe, HYBRID

class CertificateFailures(unittest.TestCase):
    def test_certificate_rejections(self):
        code, groups = run(['list','-tls1_3','-tls-groups'])
        self.assertEqual(code, 0, groups)
        self.assertIn(HYBRID, groups)
        with tempfile.TemporaryDirectory() as d:
            cert, key = str(Path(d)/'cert.pem'), str(Path(d)/'key.pem')
            code, output = run(['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'])
            self.assertEqual(code,0,output)
            with socket.socket() as s:
                s.bind(('127.0.0.1',0))
                port=s.getsockname()[1]
            server=subprocess.Popen(['openssl','s_server','-accept',f'127.0.0.1:{port}','-cert',cert,'-key',key,'-tls1_3','-groups',HYBRID,'-www'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                time.sleep(.5)
                self.assertIsNone(server.poll())
                cases = [
                    ('valid','localhost',['-CAfile',cert],'demonstrated'),
                    ('wrong hostname','not-localhost.example',['-CAfile',cert],'inconclusive'),
                    ('untrusted','localhost',['-no-CAfile','-no-CApath','-no-CAstore'],'inconclusive'),
                    ('expired at future verification time','localhost',['-CAfile',cert,'-attime',str(int(time.time())+172800)],'inconclusive'),
                ]
                for label, host, trust, expected in cases:
                    with self.subTest(label=label):
                        code,out=run(['s_client','-connect',f'127.0.0.1:{port}','-servername','localhost','-verify_hostname',host,'-verify_return_error','-tls1_3','-groups',HYBRID,'-brief',*trust])
                        result=parse_probe(code,out,HYBRID)
                        self.assertEqual(result['status'],expected,out)
                        if expected=='inconclusive':
                            self.assertNotEqual(code,0,out)
                            self.assertIsNone(result['negotiated_group'])
                            self.assertIsNone(result['certificate_verified'])
            finally:
                server.terminate()
                try: server.wait(timeout=3)
                except subprocess.TimeoutExpired: server.kill();server.wait()
