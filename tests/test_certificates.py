import unittest, tempfile
from pathlib import Path
from unittest.mock import patch
from certificates import inventory, inspect_pem
from quantumwatch import run
class CertificateInventory(unittest.TestCase):
    def test_real_certificate(self):
        with tempfile.TemporaryDirectory() as d:
            cert=Path(d)/'cert.pem';key=Path(d)/'key.pem'
            code,out=run(['req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=localhost'])
            self.assertEqual(code,0,out)
            result=inspect_pem(cert.read_text())
            self.assertIsNotNone(result)
            self.assertEqual(result['signature_algorithm'],'sha256WithRSAEncryption')
            self.assertEqual(result['public_key_algorithm'],'rsaEncryption')
            self.assertIsNotNone(result['sha256_fingerprint'])
            inv=inventory(0,cert.read_text()+'\nVerify return code: 0 (ok)\n')
            self.assertEqual(inv['status'],'observed')
            self.assertEqual(len(inv['certificates']),1)
    def test_failed_verification(self):
        self.assertEqual(inventory(1,'Verify return code: 0 (ok)')['status'],'inconclusive')
        self.assertEqual(inventory(0,'verify error\nVerify return code: 0 (ok)')['status'],'inconclusive')
    def test_missing_and_excessive_pems(self):
        self.assertEqual(inventory(0,'Verify return code: 0 (ok)')['status'],'inconclusive')
        pem='-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n'
        with patch('certificates.inspect_pem') as inspect:
            self.assertEqual(inventory(0,pem*13+'Verify return code: 0 (ok)')['status'],'inconclusive')
            inspect.assert_not_called()
    def test_invalid_pem(self):
        self.assertIsNone(inspect_pem('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----'))
