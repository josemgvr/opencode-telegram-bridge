#!/usr/bin/env python3
"""Operator-only installer for a NEW demo directory. No dependency installs or network."""
import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def install(target: Path):
    if not sys.platform.startswith('linux') or os.getuid() == 0:
        raise ValueError('Run as an ordinary Linux user, not root.')
    # Fresh directory only; never merge with an existing project/configuration.
    parent = target.expanduser().absolute().parent.resolve(strict=True)
    target = parent / target.name
    if target.exists() or target.is_symlink():
        raise ValueError('Destination must not exist. Choose a new demo directory.')
    if target == ROOT or ROOT in target.parents:
        raise ValueError('Choose a destination outside the source checkout.')
    manifest = json.loads((ROOT / 'install-manifest.json').read_text(encoding='utf-8'))
    target.mkdir(mode=0o700)
    try:
        for source, dest in manifest:
            src = ROOT / source
            dst = target / dest
            if not src.is_file() or src.is_symlink() or ROOT not in src.resolve().parents or target not in dst.resolve().parents:
                raise ValueError('Invalid installation manifest entry.')
            dst.parent.mkdir(parents=True, exist_ok=True)
            with src.open('rb') as f, dst.open('xb') as out:
                shutil.copyfileobj(f, out)
            dst.chmod(0o700 if dst.suffix == '.sh' else 0o600)
        (target / 'specs').mkdir(mode=0o700)
        (target / 'specs' / 'demo.md').write_text('# Synthetic demo\n\nChoose a text or table report. No real data.\n', encoding='utf-8')
        (target / '.gitignore').write_text('.opencode/\ntelegram-bridge/\nopencode.json\nopencode.jsonc\n.env*\n*.log\n', encoding='utf-8')
        config = target / 'telegram-bridge' / 'configure-security.py'
        subprocess.run([sys.executable, '-E', '-s', '-B', str(config), '--project', str(target)], check=True)
        subprocess.run([sys.executable, '-E', '-s', '-B', str(config), '--project', str(target), '--check'], check=True)
    except Exception:
        # Do not recursively delete a destination on failure; keep it for local review.
        raise RuntimeError('Installation incomplete. Review the new directory; do not start OpenCode there.') from None
    print(f'Demo installed: {target}. Configure a model locally and verify both plugins before use.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', type=Path, required=True)
    try:
        install(parser.parse_args().project)
    except (ValueError, OSError, RuntimeError) as error:
        parser.exit(1, f'{error}\n')
