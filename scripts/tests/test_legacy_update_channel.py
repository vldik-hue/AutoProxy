"""A release must remain installable through the frozen AutoProxy 0.2.4 updater."""
import hashlib,json,re,sys,tempfile,unittest,zipfile
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import prepare_release
import support_config

class LegacyUpdateChannelTest(unittest.TestCase):
    def test_prepared_manifest_and_both_apk_names_work_for_024_clients(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);apk=root/'input.apk';source=root/'source.zip';output=root/'release'
            with zipfile.ZipFile(apk,'w') as z: z.writestr('assets/support-default.json',json.dumps({'revision':1,'enabled':False,'bank':'SBER','url':''}))
            with zipfile.ZipFile(source,'w') as z:
                for name,text in {'app/build.gradle.kts':'versionName = "0.2.7"','vendor/tgwsproxy-upstream/native/go.mod':'module test','LICENSE':'GPL','docs/QUICK_START.md':'Install','docs/CHANGELOG.md':'Changes'}.items():z.writestr(name,text)
            def sdk(command,**kwargs):
                if 'verify' in command: return SimpleNamespace(stdout='Signer #1 certificate SHA-256 digest: '+prepare_release.CERT+'\n')
                return SimpleNamespace(stdout="package: name='io.github.vldik.autoproxy' versionCode='10' versionName='0.2.7'\nsdkVersion:'26'\nnative-code: 'arm64-v8a'\n")
            with patch.object(prepare_release.subprocess,'run',sdk),patch.object(support_config,'sign_config',lambda config:{'payload':'fixture','signature':'fixture'}):
                prepare_release.prepare(apk,source,output)
            manifest=json.loads((output/'update.json').read_text())
            self.assertRegex(manifest['downloadUrl'],r'^https://github\.com/vldik-hue/AutoProxy/releases/download/[A-Za-z0-9._-]+/AutoProxy-[A-Za-z0-9._-]+-personal\.apk$')
            self.assertEqual(apk.read_bytes(),(output/'AutoProxy.apk').read_bytes())
            self.assertEqual(apk.read_bytes(),(output/'AutoProxy-0.2.7-personal.apk').read_bytes())
            self.assertEqual(hashlib.sha256(apk.read_bytes()).hexdigest(),manifest['sha256'])
            self.assertIn('  AutoProxy-0.2.7-personal.apk',(output/'SHA256SUMS.txt').read_text())

if __name__=='__main__':unittest.main()
