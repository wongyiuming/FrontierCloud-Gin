"""Source-only build-context check; the Docker subprocess is an inert tar sink."""
import fnmatch
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which('bash') and shutil.which('git'), 'requires source checkout and Bash')
class ArchivedBuildInputs(unittest.TestCase):
    builders = {'scripts/build-native-images.sh',
                'scripts/test-storage-certificate-containers.sh'}

    def test_every_archive_builder_has_a_copy_input_check(self):
        discovered = {path.relative_to(ROOT).as_posix()
                      for path in (ROOT / 'scripts').rglob('*.sh')
                      if re.search(r'\bgit\s+archive\b', path.read_text())}
        self.assertEqual(discovered, self.builders,
                         'Add every new archive builder to the actual COPY-input checks')

    def capture(self, checkout, script, revision, output):
        source = (checkout / script).read_text()
        binary = output / 'bin'
        binary.mkdir()
        capture, arguments = output / 'context.tar', output / 'arguments.json'
        docker = binary / 'docker'
        docker.write_text('#!/usr/bin/env python3\nimport json,os,shutil,sys\n'
                          'assert "build" in sys.argv[1:]\n'
                          'json.dump(sys.argv[1:],open(os.environ["FC_ARGUMENT_CAPTURE"],"w"))\n'
                          'with open(os.environ["FC_ARCHIVE_CAPTURE"],"wb") as output:\n'
                          ' shutil.copyfileobj(sys.stdin.buffer,output)\n', encoding='utf8')
        docker.chmod(0o700)
        env = dict(os.environ, PATH=str(binary) + os.pathsep + os.environ['PATH'],
                   FRONTIERCLOUD_IMAGE_SOURCE='local', FC_ARCHIVE_CAPTURE=str(capture),
                   FC_ARGUMENT_CAPTURE=str(arguments))
        if script == 'scripts/build-native-images.sh':
            command = ['bash', script, revision, 'web-only']
        else:
            # Execute the actual selector and archive/build command only. The
            # surrounding script is heavyweight container acceptance and must
            # never run as part of this source-only check.
            selector = re.search(r'(?ms)^paths=\([^\n]*\)\n(?:if git cat-file.*?^fi\n)?', source)
            pipeline = re.search(r'(?m)^git archive[^\n]+\|[^\n]+docker build[^\n]+$', source)
            self.assertIsNotNone(selector, script)
            self.assertIsNotNone(pipeline, script)
            command = ['bash', '-c', 'set -euo pipefail\nrevision="$1"\ndriver=archive-input-check\n' +
                       selector.group() + pipeline.group() + '\n', 'archive-input-check', revision]
        subprocess.run(command, cwd=checkout, env=env, check=True, capture_output=True, timeout=30)
        args = json.loads(arguments.read_text())
        self.assertEqual(args[-1], '-', 'The inspected context must be the actual build stdin')
        self.assertEqual(args[args.index('-f') + 1], 'Dockerfile.gin')
        target = args[args.index('--target') + 1] if '--target' in args else None
        return capture, target

    def assert_copy_inputs(self, capture, target):
        with tarfile.open(capture) as archive:
            names = set(archive.getnames())
            for filename in ('Dockerfile', 'Dockerfile.gin'):
                content = archive.extractfile(filename).read().decode()
                stage, found_target = None, target is None
                for line in content.replace('\\\n', ' ').splitlines():
                    if not re.match(r'(?i)^(?:FROM|COPY)\s', line.strip()):
                        continue
                    parts = shlex.split(line.strip())
                    if not parts:
                        continue
                    if parts[0].upper() == 'FROM':
                        if target and stage == target:
                            break
                        stage = parts[-1] if len(parts) >= 4 and parts[-2].upper() == 'AS' else None
                        found_target = found_target or stage == target
                    if parts[0].upper() != 'COPY' or any(part.startswith('--from=') for part in parts):
                        continue
                    for source in (part for part in parts[1:-1] if not part.startswith('--')):
                        source = source.removeprefix('./').rstrip('/')
                        self.assertTrue(any(fnmatch.fnmatch(name, source) or name.startswith(source + '/')
                                            for name in names), (filename, target, source))
                self.assertTrue(found_target, (filename, target))
            self.assertIn('cmd/frontiercloud-host-security/main_linux.go', names)
            self.assertNotIn('.env', names)
            self.assertFalse(any(name.startswith(('.git/', 'data/')) for name in names))

    def test_all_committed_web_build_targets_have_copy_inputs(self):
        revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        for script in sorted(self.builders):
            with self.subTest(script=script), tempfile.TemporaryDirectory(prefix='fc-context-check-') as directory:
                capture, target = self.capture(ROOT, script, revision, Path(directory))
                self.assert_copy_inputs(capture, target)



if __name__ == "__main__":
    unittest.main()
