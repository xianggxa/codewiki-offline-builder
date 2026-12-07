"""Build dependency selection checks; no Windows executable is produced here."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import build_windows as build


class BuildEnvironmentTests(unittest.TestCase):
    def test_warm_project_environment_never_invokes_pip(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            python = root / '.build-venv' / 'Scripts' / 'python.exe'
            python.parent.mkdir(parents=True)
            python.touch()
            with mock.patch.object(build, 'installed_packager', return_value='6.22.3') as probe, \
                    mock.patch.object(build.subprocess, 'run') as run:
                self.assertEqual(build.select_build_python(root), str(python))
            probe.assert_called_once_with(str(python))
            run.assert_not_called()

    def test_explicit_old_environment_is_reused_without_install(self):
        with mock.patch.object(build, 'installed_packager', return_value='6.22.3'), \
                mock.patch.object(build.subprocess, 'run') as run:
            old = str(Path('/old-build/python.exe').resolve())
            self.assertEqual(build.select_build_python(Path('/new-build'), old, True), old)
        run.assert_not_called()

    def test_offline_missing_packager_never_creates_or_downloads(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(build, 'installed_packager', return_value=None), \
                mock.patch.object(build.subprocess, 'run') as run:
            with self.assertRaisesRegex(SystemExit, 'Offline build'):
                build.select_build_python(Path(directory), offline=True)
        run.assert_not_called()

    def test_missing_explicit_environment_does_not_fall_back_to_install(self):
        with mock.patch.object(build, 'installed_packager', return_value=None), \
                mock.patch.object(build.subprocess, 'run') as run:
            with self.assertRaisesRegex(SystemExit, '--build-python'):
                build.select_build_python(Path('/new-build'), '/missing/python.exe')
        run.assert_not_called()

    def test_packager_probe_never_uses_pip(self):
        with mock.patch.object(build.subprocess, 'run', return_value=
                               subprocess.CompletedProcess([], 0, '6.22.3\n', '')) as run:
            self.assertEqual(build.installed_packager('python.exe'), '6.22.3')
        args = run.call_args.args[0]
        self.assertEqual(args[:2], ['python.exe', '-c'])
        self.assertNotIn('pip', args)


if __name__ == '__main__':
    unittest.main()
