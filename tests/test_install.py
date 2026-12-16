import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

@unittest.skipUnless(sys.platform.startswith('linux') and os.getuid() != 0, 'ordinary Linux user required')
class InstallTests(unittest.TestCase):
    def test_fresh_demo_and_refuse_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / 'new-demo'
            args = [sys.executable, '-B', str(ROOT/'install.py'), '--project', str(target)]
            p = subprocess.run(args, capture_output=True, text=True, timeout=30)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            cfg = json.loads((target/'opencode.jsonc').read_text())
            self.assertEqual(cfg['default_agent'], 'orchestrator')
            self.assertTrue(any(x.get('resource') == 'shell:*' and x['effect'] == 'deny' for x in cfg['policies']))
            self.assertFalse((target/'telegram-bridge/config.json').exists())
            self.assertFalse((target/'.opencode/plugins/model-routing/index.ts').exists())
            self.assertTrue((target/'.opencode/plugins/away-mode/feedback.ts').exists())
            self.assertFalse((target/'.opencode/plugins/sdd-hooks/index.ts').exists())
            marker = (target/'specs/demo.md').read_bytes()
            self.assertNotEqual(subprocess.run(args, capture_output=True, timeout=30).returncode, 0)
            self.assertEqual((target/'specs/demo.md').read_bytes(), marker)
