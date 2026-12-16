"""Linux-specific regression tests. No real bot, user secrets or project data."""
import contextlib
import os
import pathlib
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

BRIDGE = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BRIDGE))
import remote
from battery import BatteryAlerts, read_power
from security import linux_encrypt, linux_decrypt, hotp, LINUX_MAGIC

SEED = b'12345678901234567890'
PHRASE = 'synthetic phrase for testing only'

@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux only')
class LinuxTests(unittest.TestCase):
    def setUp(self):
        import pwd
        self.tmp = tempfile.TemporaryDirectory(dir=pwd.getpwuid(os.getuid()).pw_dir)
        self.addCleanup(self.tmp.cleanup)
        self.state = pathlib.Path(self.tmp.name) / 'SDDRemoteHardened'
        self.addCleanup(patch.stopall)
        patch.object(remote, 'HOME', self.state).start()
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        remote.protect_state(create=True)

    def test_battery_distinguishes_external_power_from_charging_status(self):
        sysfs = pathlib.Path(self.tmp.name) / 'power_supply'
        adapter = sysfs / 'AC'
        battery = sysfs / 'BAT0'
        adapter.mkdir(parents=True)
        battery.mkdir()
        (adapter / 'type').write_text('Mains\n')
        (adapter / 'online').write_text('1\n')
        (battery / 'type').write_text('Battery\n')
        (battery / 'capacity').write_text('98\n')
        (battery / 'status').write_text('Not charging\n')
        self.assertEqual(read_power(sysfs), (True, 98))
        (adapter / 'online').write_text('0\n')
        self.assertEqual(read_power(sysfs), (False, 98))

    def test_battery_alerts_retry_and_skip_superseded_thresholds(self):
        alerts = BatteryAlerts()
        messages = []
        alerts.check(True, 98, messages.append)
        alerts.check(False, 98, messages.append)
        alerts.check(False, 50, messages.append)
        alerts.check(False, 50, messages.append)
        with patch.object(remote.Telegram, 'send', side_effect=RuntimeError('Telegram no disponible')) as send:
            with self.assertRaises(RuntimeError):
                alerts.check(False, 25, send)
        alerts.check(False, 9, messages.append)
        alerts.check(False, 8, messages.append)
        self.assertEqual(len(messages), 3)
        self.assertIn('Cargador desconectado', messages[0])
        self.assertIn('50 %', messages[1])
        self.assertIn('9 %', messages[2])
        self.assertIn('Conecta el cargador', messages[2])
        alerts.check(True, 15, messages.append)
        alerts.check(False, 15, messages.append)
        alerts.check(False, 14, messages.append)
        self.assertEqual(len(messages), 4)
        self.assertIn('Cargador desconectado', messages[3])

    def test_encrypted_envelope_roundtrip_randomized_and_authenticated(self):
        a = linux_encrypt(SEED, PHRASE)
        b = linux_encrypt(SEED, PHRASE)
        self.assertTrue(a.startswith(LINUX_MAGIC))
        self.assertNotEqual(a,b)
        self.assertNotIn(SEED,a)
        self.assertEqual(linux_decrypt(a,PHRASE),SEED)
        with self.assertRaises(ValueError):
            linux_decrypt(a,'different synthetic passphrase')
        with self.assertRaises(ValueError):
            linux_decrypt(a[:-1]+bytes([a[-1]^1]), PHRASE)
        with self.assertRaises(ValueError):
            linux_decrypt(SEED, PHRASE)
        with self.assertRaises(ValueError):
            linux_encrypt(SEED,'short')

    def test_state_modes_and_atomic_write(self):
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode),0o700)
        p=self.state/'demo'
        remote.atomic(p,b'fixture')
        self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o600)
        remote.protect_state()
        p.chmod(0o644)
        with self.assertRaises(RuntimeError):remote.protect_state()

    def test_state_rejects_directory_permissions(self):
        self.state.chmod(0o755)
        with self.assertRaises(RuntimeError):remote.protect_state()

    def test_state_rejects_symlink_and_hardlink(self):
        p=pathlib.Path(self.tmp.name)/'outside'
        p.write_bytes(b'fixture');p.chmod(0o600)
        alias=self.state/'alias'
        alias.symlink_to(p)
        with self.assertRaises(RuntimeError):remote.protect_state()
        alias.unlink()
        os.link(p,alias)
        with self.assertRaises(RuntimeError):remote.protect_state()

    def test_state_rejects_directory_symlink(self):
        self.state.rmdir()
        target=pathlib.Path(self.tmp.name)/'actual';target.mkdir(mode=0o700)
        self.state.symlink_to(target,target_is_directory=True)
        with self.assertRaises(RuntimeError):remote.protect_state()

    def test_lock_excludes_other_process_and_releases(self):
        code="""import pathlib,sys;sys.path.insert(0,sys.argv[1]);import remote;remote.HOME=pathlib.Path(sys.argv[2])
try:
    with remote.exclusive(): pass
except RuntimeError:sys.exit(3)
"""
        args=[sys.executable,'-B','-c',code,str(BRIDGE),str(self.state)]
        with remote.exclusive():
            self.assertEqual(subprocess.run(args,timeout=10).returncode,3)
        self.assertEqual(subprocess.run(args,timeout=10).returncode,0)
        remote.protect_state()

    def test_lock_refuses_symbolic_link(self):
        p=pathlib.Path(self.tmp.name)/'outside';p.write_bytes(b'unchanged')
        (self.state/'instance.lock').symlink_to(p)
        with self.assertRaises(OSError):
            with remote.exclusive():self.fail('unsafe lock acquired')
        self.assertEqual(p.read_bytes(),b'unchanged')

    def test_enroll_and_unlock_real_linux_envelope_preserves_counter(self):
        timestamp=3000
        code=hotp(SEED,timestamp//30)
        with patch.object(remote,'enrollment',return_value=(SEED,'SYNTHETIC')),patch.object(remote,'hidden',side_effect=[PHRASE,PHRASE,code[:3]+' '+code[3:]]),patch.object(remote.time,'time',return_value=timestamp),patch('builtins.print'):
            remote.enroll()
        self.assertTrue((self.state/'totp.linux.aead').is_file())
        self.assertFalse((self.state/'totp.dpapi').exists())
        remote.protect_state()
        with contextlib.closing(sqlite3.connect(self.state/'security.sqlite3')) as db:
            self.assertEqual(db.execute('SELECT last_step FROM auth WHERE id=1').fetchone()[0],100)
        with patch.object(remote,'hidden',return_value=PHRASE):
            self.assertEqual(remote.unlock_seed(),SEED)

    def test_refuses_plaintext_and_wrong_phrase(self):
        remote.atomic(remote.seed_path(),SEED)
        with patch.object(remote,'hidden',return_value=PHRASE),patch('sys.stderr'):
            with self.assertRaises(ValueError):remote.unlock_seed()

    def test_rejects_root_before_creating_state(self):
        with patch.object(remote.os,'getuid',return_value=0),patch.object(remote,'protect_state') as protect,patch('sys.argv',['remote.py','setup']),patch('sys.stderr'):
            self.assertEqual(remote.main(),1)
        protect.assert_not_called()

if __name__=='__main__':unittest.main()
