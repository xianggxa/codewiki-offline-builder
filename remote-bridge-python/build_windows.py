#!/usr/bin/env python3
"""Run with the SAME Windows Python that runs the proven original script."""
import argparse
import importlib.metadata
import os
from pathlib import Path
import shutil
import subprocess
import sys
from zipfile import ZIP_DEFLATED, ZipFile


def installed_packager(python):
    """Check the actual interpreter without invoking pip or an index."""
    code = ('import PyInstaller; from packaging.version import Version; '
            'v = Version(PyInstaller.__version__); '
            'assert Version("6.9") <= v < Version("7"); print(v)')
    try:
        result = subprocess.run([str(python), '-c', code], capture_output=True,
                                text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def select_build_python(root, build_python=None, offline=False):
    if build_python:
        # An explicitly supplied existing environment is never modified.
        python = str(Path(build_python).resolve())
        version = installed_packager(python)
        if not version:
            raise SystemExit('--build-python must point to an existing Python with PyInstaller>=6.9,<7.')
        print('Reusing build environment:', python, 'PyInstaller:', version)
        return python
    env_dir = root / '.build-venv'
    env_python = env_dir / 'Scripts' / 'python.exe'
    candidates = ([str(env_python)] if env_python.is_file() else []) + [sys.executable]
    for python in candidates:
        version = installed_packager(python)
        if version:
            print('Reusing installed PyInstaller:', version, 'from:', python)
            return python
    if offline:
        raise SystemExit('Offline build: no installed PyInstaller>=6.9,<7 found. '
                         'Use --build-python "OLD_PROJECT\\.build-venv\\Scripts\\python.exe" '
                         'to reuse the working build environment.')
    subprocess.run([sys.executable, '-m', 'venv', '--system-site-packages', str(env_dir)], check=True)
    python = str(env_python)
    try:
        subprocess.run([python, '-m', 'pip', 'install', 'PyInstaller>=6.9,<7'], check=True)
    except subprocess.CalledProcessError:
        raise SystemExit('PyInstaller installation failed using the configured pip index. '
                         'An empty index result can mean no compatible package is available. '
                         'Reuse the working environment with --build-python; no pywinpty upgrade was requested.')
    if not installed_packager(python):
        raise SystemExit('Installed PyInstaller could not be imported or is outside >=6.9,<7.')
    return python


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-python', help='reuse an existing Python with compatible PyInstaller; never install into it')
    parser.add_argument('--offline', action='store_true', help='do not install/download build dependencies')
    parser.add_argument('--require-fast-pty', action='store_true',
                        help='require the pinned high-throughput pywinpty version in the build and bundled EXE')
    args = parser.parse_args()
    if os.name != 'nt':
        raise SystemExit('Windows is required to build this Windows executable.')
    root = Path(__file__).resolve().parent
    try:
        import winpty
        from winpty import PtyProcess
        version = importlib.metadata.version('pywinpty')
    except ImportError:
        raise SystemExit('Use the Python environment where your ORIGINAL bridge works. '
                         'This builder will not silently replace your pywinpty version.')
    print('Build interpreter:', sys.executable)
    print('Existing pywinpty:', version, winpty.__file__)
    python = select_build_python(root, args.build_python, args.offline)
    subprocess.run([python, '-c',
                    'import importlib.metadata as m, winpty; '
                    'assert m.version("pywinpty") == ' + repr(version) + ', "pywinpty changed"; '
                    'assert winpty.__file__ == ' + repr(winpty.__file__) + ', "pywinpty path changed"'],
                   check=True)
    doctor_flags = ['--require-fast-pty'] if args.require_fast_pty else []
    if doctor_flags:
        subprocess.run([python, str(root / 'remote_bridge.py'), 'doctor', *doctor_flags],
                       cwd=root, check=True, timeout=60)
    subprocess.run([python, '-m', 'unittest', 'discover', '-s', 'tests', '-v'], cwd=root, check=True)
    release = root / 'dist' / 'remote-bridge-opencode'
    skill_dir = release / 'remote-bridge'
    if release.exists():
        shutil.rmtree(release)
    release.mkdir(parents=True)
    subprocess.run([python, '-m', 'PyInstaller', '--noconfirm', '--clean', '--onedir',
                    '--console', '--noupx', '--collect-all', 'winpty',
                    '--copy-metadata', 'pywinpty',
                    '--contents-directory', '_internal', '--name', 'remote-bridge',
                    '--distpath', str(release),
                    '--workpath', str(root / 'build'), '--specpath', str(root / 'build'),
                    str(root / 'remote_bridge.py')], cwd=root, check=True)
    template = root.parent / 'remote-bridge-opencode'
    for src, dest in ((template / 'remote-bridge' / 'SKILL.md', skill_dir / 'SKILL.md'),
                      (template / 'README.md', release / 'README.md'),
                      (template / 'install-global.cmd', release / 'install-global.cmd')):
        if not src.is_file():
            raise SystemExit('Missing skill template: ' + str(src))
        shutil.copy2(src, dest)
    exe = skill_dir / 'remote-bridge.exe'
    subprocess.run([str(exe), '--version'], check=True, timeout=60)
    subprocess.run([str(exe), '--help'], check=True, timeout=60)
    subprocess.run([str(exe), 'doctor', *doctor_flags], check=True, timeout=60)
    archive = root / 'dist' / 'remote-bridge-opencode-onedir.zip'
    with ZipFile(archive, 'w', ZIP_DEFLATED) as package:
        for path in sorted(release.rglob('*')):
            if path.is_file():
                package.write(path, path.relative_to(release.parent))
    print('\nBuilt:', archive)
    print('Extract the archive first, then run install-global.cmd.')
    print('Help/version smoke tests passed; bastion authentication is NOT automatically tested.')
    print('The target PC needs Windows and ssh.exe, but does not need Python installed.')


if __name__ == '__main__':
    main()
