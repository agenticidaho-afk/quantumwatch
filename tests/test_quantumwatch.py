import unittest
from quantumwatch import hostname, parse_probe
class Tests(unittest.TestCase):
    def test_host(self): self.assertEqual(hostname('Example.COM.'),'example.com')
    def test_invalid(self):
        for x in ['https://example.com','example.com:443','127.0.0.1','-bad.com','foo','a..com']:
            with self.subTest(x=x), self.assertRaises(ValueError):hostname(x)
    def test_hybrid(self):
        self.assertEqual(parse_probe(0,'Protocol version: TLSv1.3\nNegotiated TLS1.3 group: X25519MLKEM768\nVerification: OK','X25519MLKEM768')['status'],'demonstrated')
    def test_no_false_positive(self):
        for code,out in [(1,'Protocol version: TLSv1.3\nNegotiated TLS1.3 group: X25519MLKEM768\nVerification: OK'),(0,'Protocol version: TLSv1.3\nNegotiated TLS1.3 group: X25519\nVerification: OK'),(0,'Protocol version: TLSv1.3\nNegotiated TLS1.3 group: X25519MLKEM768'),(None,'timeout')]:
            self.assertEqual(parse_probe(code,out,'X25519MLKEM768')['status'],'inconclusive')
if __name__=='__main__':unittest.main()
