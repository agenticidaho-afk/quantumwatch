"""Real, isolated TLS integration tests; no public network needed."""
import socket, subprocess, tempfile, time, unittest
from pathlib import Path
from quantumwatch import run, parse_probe, HYBRID

class TLSIntegration(unittest.TestCase):
    def test_real_handshakes(self):
        code, groups = run(['list','-tls1_3','-tls-groups'])
        if code != 0 or HYBRID not in groups:
            self.skipTest('OpenSSL hybrid support unavailable')
        with tempfile.TemporaryDirectory() as d:
            cert, key = str(Path(d)/'cert.pem'), str(Path(d)/'key.pem')
            code, out = run(['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'])
            self.assertEqual(code,0,out)
            with socket.socket() as s:
                s.bind(('127.0.0.1',0)); port=s.getsockname()[1]
            for allowed, offered, expected in [('X25519:'+HYBRID,'X25519','demonstrated'),('X25519:'+HYBRID,HYBRID,'demonstrated'),('X25519',HYBRID,'inconclusive')]:
                server=subprocess.Popen(['openssl','s_server','-accept',f'127.0.0.1:{port}','-cert',cert,'-key',key,'-tls1_3','-groups',allowed,'-www'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                try:
                    time.sleep(.4)
                    self.assertIsNone(server.poll(),'Loopback TLS server did not start')
                    code,out=run(['s_client','-connect',f'127.0.0.1:{port}','-servername','localhost','-verify_hostname','localhost','-verify_return_error','-CAfile',cert,'-tls1_3','-groups',offered,'-brief'])
                    result=parse_probe(code,out,offered)
                    self.assertEqual(result['status'],expected,out)
                    if expected=='demonstrated':self.assertEqual(result['handshake_signature_type'],'rsa_pss_rsae_sha256')
                finally:
                    server.terminate()
                    try: server.wait(timeout=3)
                    except subprocess.TimeoutExpired: server.kill(); server.wait()
