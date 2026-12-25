"""Publication must preserve the current release when preparation/upload fails."""
import hashlib,json,sys,tempfile,unittest,urllib.error,urllib.parse
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import auto_release as release

class GitHubFixture:
    """In-memory external GitHub boundary; real publication code runs unchanged."""
    def __init__(self,fail_upload=False,concurrent=False):
        self.latest=1;self.releases={1:{'id':1,'draft':False,'body':'Previous published release','assets':[]}}
        self.fail_upload=fail_upload;self.concurrent=concurrent;self.created=False;self.upload_count=0
    def __call__(self,method,path,data=None,body=None,kind=None):
        if method=='GET' and path.endswith('/releases/latest'):
            if self.concurrent and self.upload_count: return {'id':99}
            return self.releases[self.latest].copy()
        if method=='POST' and path.endswith('/releases'):
            self.created=True
            self.releases[2]={'id':2,**data,'assets':[],'upload_url':'https://uploads.github.com/repos/vldik-hue/AutoProxy/releases/2/assets{?name,label}'}
            return self.releases[2].copy()
        if method=='POST' and path.startswith('https://uploads.github.com/'):
            if self.fail_upload: raise urllib.error.HTTPError(path,500,'fixture upload failed',{},None)
            name=urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)['name'][0]
            asset={'id':100+self.upload_count,'name':name,'size':len(body),'state':'uploaded','digest':'sha256:'+hashlib.sha256(body).hexdigest()}
            self.upload_count+=1;self.releases[2]['assets'].append(asset)
            return asset
        if path.endswith('/releases/2'):
            if method=='GET': return self.releases[2].copy()
            if method=='PATCH':
                self.releases[2].update(data);self.latest=2;return self.releases[2].copy()
            if method=='DELETE':
                if not self.releases[2]['draft']: raise AssertionError('Attempt to delete published data')
                del self.releases[2];return None
        raise AssertionError('Unexpected fixture request '+method+' '+path)

class PublishGateTest(unittest.TestCase):
    def metadata(self):
        return {'versionName':'0.2.5','sha256':hashlib.sha256(b'fixture apk').hexdigest(),'downloadUrl':'https://github.com/vldik-hue/AutoProxy/releases/download/v0.2.5/AutoProxy-0.2.5-personal.apk'}
    def setUp(self):
        # Fixture publications must never write fake releases to the Actions summary.
        boundary=patch.object(release,'summary',lambda text:None)
        boundary.start();self.addCleanup(boundary.stop)
    def fixture(self,root,complete=True):
        output=root/'output';output.mkdir()
        data={'AutoProxy.apk':b'fixture apk'}
        if complete:
            data.update({'AutoProxy-0.2.5-personal.apk':b'fixture apk','AutoProxy-0.2.5-source.zip':b'fixture corresponding source','update.json':json.dumps(self.metadata()).encode(),'LICENSE':b'GPL','INSTALL.txt':b'Install','CHANGELOG.txt':b'Changes'})
        for name,content in data.items(): (output/name).write_bytes(content)
        (output/'SHA256SUMS.txt').write_text(''.join(hashlib.sha256(content).hexdigest()+'  '+name+'\n' for name,content in data.items()))
        plan={'publish':True,'base_release':{'id':1},'output':str(output),'versionName':'0.2.5','verification':{'upstream':{'version':'1.11.11'},'tests':58}}
        path=root/'plan.json';path.write_text(json.dumps(plan));return path
    def public_download(self,url,limit=None,expected=None):
        if url.endswith('update.json'): return json.dumps(self.metadata()).encode()
        if url.endswith(('AutoProxy.apk','AutoProxy-0.2.5-personal.apk')):
            if expected!=hashlib.sha256(b'fixture apk').hexdigest(): raise ValueError('wrong expected digest')
            return b'fixture apk'
        raise AssertionError('Unexpected download')

    def rewrite_checksums(self,output):
        (output/'SHA256SUMS.txt').write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.name+'\n' for p in output.iterdir() if p.name!='SHA256SUMS.txt'))

    def test_incompatible_metadata_blocks_publication_even_with_valid_checksums(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);plan=self.fixture(root);output=root/'output';metadata=self.metadata()
            metadata['downloadUrl']='https://github.com/vldik-hue/AutoProxy/releases/download/v0.2.5/AutoProxy.apk'
            (output/'update.json').write_text(json.dumps(metadata));self.rewrite_checksums(output);github=GitHubFixture()
            with patch.object(release,'api',github),self.assertRaisesRegex(ValueError,'incompatible'):release.publish(root,plan)
            self.assertFalse(github.created);self.assertEqual(1,github.latest)

    def test_different_legacy_apk_blocks_publication_even_with_valid_checksums(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);plan=self.fixture(root);output=root/'output'
            (output/'AutoProxy-0.2.5-personal.apk').write_bytes(b'different APK');self.rewrite_checksums(output);github=GitHubFixture()
            with patch.object(release,'api',github),self.assertRaisesRegex(ValueError,'same APK'):release.publish(root,plan)
            self.assertFalse(github.created);self.assertEqual(1,github.latest)

    def test_missing_corresponding_source_blocks_publication(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);plan=self.fixture(root,complete=False);github=GitHubFixture()
            with patch.object(release,'api',github),patch.object(release,'download',self.public_download),self.assertRaises(ValueError): release.publish(root,plan)
            self.assertFalse(github.created);self.assertEqual(1,github.latest)

    def test_changed_artifact_stops_before_creating_release(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);plan=self.fixture(root);(root/'output/AutoProxy.apk').write_bytes(b'tampered');github=GitHubFixture()
            with patch.object(release,'api',github),self.assertRaises(ValueError): release.publish(root,plan)
            self.assertFalse(github.created);self.assertEqual(1,github.latest)

    def test_failed_upload_preserves_old_latest_and_cleans_own_draft(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);plan=self.fixture(root);github=GitHubFixture(fail_upload=True)
            with patch.object(release,'api',github),self.assertRaises(urllib.error.HTTPError): release.publish(root,plan)
            self.assertEqual(1,github.latest);self.assertNotIn(2,github.releases)
            self.assertEqual('Previous published release',github.releases[1]['body'])

    def test_manual_release_during_upload_is_not_superseded(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);plan=self.fixture(root);github=GitHubFixture(concurrent=True)
            with patch.object(release,'api',github),self.assertRaises(ValueError): release.publish(root,plan)
            self.assertNotIn(2,github.releases);self.assertFalse(github.releases[1]['draft'])

    def test_complete_verified_assets_are_published_together(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);plan=self.fixture(root);github=GitHubFixture()
            with patch.object(release,'api',github),patch.object(release,'download',self.public_download): release.publish(root,plan)
            self.assertEqual(2,github.latest);self.assertFalse(github.releases[2]['draft'])
            self.assertEqual(8,len(github.releases[2]['assets']));self.assertFalse(github.releases[1]['draft'])

if __name__=='__main__': unittest.main()
