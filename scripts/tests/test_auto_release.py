import base64,copy,json,os,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import auto_release as release

class AutoReleaseBoundaryTest(unittest.TestCase):
    def test_download_rejects_untrusted_transport_before_network(self):
        for url in ['http://github.com/anything','https://github.com.evil.test/file','https://user:pass@github.com/file','https://github.com:8443/file','file:///etc/passwd']:
            with self.subTest(url=url),self.assertRaises(ValueError): release.download(url)

    def test_duplicate_or_unhashed_asset_blocks_build(self):
        item={'name':'AutoProxy.apk','state':'uploaded','size':1,'digest':'sha256:'+'a'*64,'browser_download_url':'https://github.com/vldik-hue/AutoProxy/releases/download/v0.2.4/AutoProxy.apk'}
        normal={'html_url':'https://github.com/vldik-hue/AutoProxy/releases/tag/v0.2.4','assets':[item]}
        self.assertEqual('AutoProxy.apk',release.asset(normal,'AutoProxy.apk')['name'])
        for changed in [dict(normal,assets=[item,item]),dict(normal,assets=[dict(item,digest=None)]),dict(normal,assets=[dict(item,browser_download_url='https://github.com/elsewhere/AutoProxy/releases/download/v1/AutoProxy.apk')])]:
            with self.subTest(changed=changed),self.assertRaises(ValueError): release.asset(changed,'AutoProxy.apk')

    def test_signed_support_is_inherited_but_tampering_stops_before_asset_write(self):
        fixture=Path(__file__).resolve().parents[2]/'ci/test-support-envelope.json'
        envelope=json.loads(fixture.read_text(encoding='utf-8'))
        with tempfile.TemporaryDirectory() as temporary:
            work=Path(temporary)/'valid';release.verify_support(work,{'support':envelope})
            config=json.loads((work/'app/src/main/assets/support-default.json').read_text(encoding='utf-8'))
            self.assertEqual('SBER',config['bank']);self.assertEqual(1,config['revision'])
            bad=copy.deepcopy(envelope);payload=json.loads(base64.b64decode(bad['payload']));payload['revision']=2
            bad['payload']=base64.b64encode(json.dumps(payload).encode()).decode()
            work=Path(temporary)/'invalid'
            import subprocess
            with self.assertRaises(subprocess.CalledProcessError): release.verify_support(work,{'support':bad})
            self.assertFalse((work/'app/src/main/assets/support-default.json').exists())

if __name__=='__main__': unittest.main()
