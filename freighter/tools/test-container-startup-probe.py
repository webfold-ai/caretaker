"""Exercise readiness measurement/negative controls using a local subprocess, not containers."""
import importlib.util
from pathlib import Path
import sys
import unittest
spec=importlib.util.spec_from_file_location("bench",Path(__file__).with_name("bench-container-startup.py"))
b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
class Test(unittest.TestCase):
    def test_probe(self):
        a,c="a"*64,"b"*64
        result=b.read_probe([sys.executable,"-c",f"import time; print('READY {a}',flush=True);time.sleep(.03);print('FULL {c}',flush=True)"],(a,c),2)
        self.assertGreater(result["full_ms"],result["ready_ms"])
        for script in [f"print('FULL {c}'); print('READY {a}')", f"print('READY {a}')",
                       f"print('READY {a}');print('FULL {c}');raise SystemExit(1)"]:
            with self.assertRaises((RuntimeError,ValueError)):
                b.read_probe([sys.executable,"-c",script],(a,c),2)
        with self.assertRaises(TimeoutError):
            b.read_probe([sys.executable,"-c","import time;time.sleep(2)"],(a,c),.05)
if __name__=="__main__":unittest.main()
