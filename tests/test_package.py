import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import package


class DistributionTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)

    def test_all_python_tests_are_in_the_distribution(self):
        for path in (package.ROOT/'tests').glob('*.py'):
            self.assertIn(str(path.relative_to(package.ROOT)),package.FILES)

    def test_exact_source_archive_has_no_runtime_or_git_metadata(self):
        self.assertEqual(package.audit(),[])
        target=self.root/'source.zip'; result=package.build(target)
        self.assertEqual(result['files'],len(package.FILES))
        with zipfile.ZipFile(target) as archive:
            paths={p.removeprefix('wechat-local-vault/') for p in archive.namelist()}
            self.assertEqual(paths,set(package.FILES)|{'DISTRIBUTION.json'})
            self.assertFalse(any('.git/' in p or p.endswith(('.db','.png','.log')) for p in paths))
            manifest=json.loads(archive.read('wechat-local-vault/DISTRIBUTION.json'))
            self.assertTrue(manifest['source_only'])
        with self.assertRaises(FileExistsError): package.build(target)

    def test_disallowed_content_fails_without_echoing_sensitive_value(self):
        for name in package.FILES:
            target=self.root/name; target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(package.ROOT/name,target)
        target=self.root/'README.md'
        target.write_text(target.read_text()+'\n'+'-----BEGIN '+'PRIVATE KEY-----'+'\n')
        with patch.object(package,'ROOT',self.root):
            issues=package.audit()
            self.assertIn({'file':'README.md','kind':'private_key'},issues)
            with self.assertRaises(ValueError): package.build(self.root/'unsafe.zip')
            self.assertFalse((self.root/'unsafe.zip').exists())


if __name__=='__main__': unittest.main()
