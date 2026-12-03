import sys, time, unittest
from quantumwatch import bounded_process, MAX_OUTPUT

class ResourceLimits(unittest.TestCase):
    def test_stdout_flood(self):
        code,out=bounded_process([sys.executable,'-c','import sys;sys.stdout.buffer.write(b"x"*1000000)'])
        self.assertIsNone(code);self.assertIn('limit exceeded',out)
    def test_stderr_flood(self):
        code,out=bounded_process([sys.executable,'-c','import sys;sys.stderr.buffer.write(b"x"*1000000)'],discard_stdout=True)
        self.assertIsNone(code);self.assertIn('limit exceeded',out)
    def test_combined_cap(self):
        code,out=bounded_process([sys.executable,'-c','import sys;sys.stdout.buffer.write(b"x"*40000);sys.stderr.buffer.write(b"y"*40000)'])
        self.assertIsNone(code);self.assertIn('limit exceeded',out)
    def test_remote_application_bytes_discarded(self):
        code,out=bounded_process([sys.executable,'-c','import sys;sys.stdout.buffer.write(b"x"*1000000);sys.stderr.write("diagnostic")'],discard_stdout=True)
        self.assertEqual(code,0);self.assertEqual(out.strip(),'diagnostic')
    def test_stalled_process(self):
        start=time.monotonic()
        code,out=bounded_process([sys.executable,'-c','import time;time.sleep(60)'],timeout=.25)
        self.assertIsNone(code);self.assertIn('timed out',out);self.assertLess(time.monotonic()-start,5)
    def test_normal_output(self):
        code,out=bounded_process([sys.executable,'-c','print("normal")'])
        self.assertEqual(code,0);self.assertEqual(out.strip(),'normal')
