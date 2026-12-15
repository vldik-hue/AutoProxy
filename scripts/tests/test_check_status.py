import base64,json,os,sys,unittest,urllib.error
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import auto_release as release

class StatusBoundary:
    def __init__(self,content=None): self.content=content;self.written=None;self.sha='existing-blob'
    def __call__(self,method,path,data=None):
        if path!='/repos/vldik-hue/AutoProxy/contents/ci/upstream-check.json': raise AssertionError('Unexpected write target')
        if method=='GET':
            if self.content is None: raise urllib.error.HTTPError(path,404,'Not Found',{},None)
            return {'sha':self.sha,'content':base64.b64encode(json.dumps(self.content).encode()).decode()}
        if method=='PUT':
            if self.content is not None and data.get('sha')!=self.sha: raise AssertionError('Missing current blob lease')
            self.written=json.loads(base64.b64decode(data['content']));return {'commit':{'sha':'new-commit'}}
        raise AssertionError('Unexpected action')

class CheckStatusTest(unittest.TestCase):
    plan={'manifest':{'versionName':'0.2.4'},'current_core':{'version':'1.11.10'},'upstream_release':{'tag_name':'v1.11.11'},'upgrade':True,'publish':True}
    def test_cloud_check_persists_actual_versions_with_current_blob(self):
        service=StatusBoundary({'schema':'autoproxy-core-check-v1','checked_at':'old'})
        with patch.dict(os.environ,{'GITHUB_ACTIONS':'true','GITHUB_RUN_ID':'123'}),patch.object(release,'api',service): release.record_check(self.plan)
        self.assertIsNotNone(service.written)
        self.assertEqual('0.2.4',service.written['autoproxy_version']);self.assertEqual('1.11.10',service.written['embedded_core'])
        self.assertEqual('1.11.11',service.written['upstream_version']);self.assertTrue(service.written['update_available'])
        self.assertTrue(service.written['checked_at']);self.assertEqual('123',service.written['workflow_run'])
    def test_first_cloud_report_creates_file(self):
        service=StatusBoundary()
        with patch.dict(os.environ,{'GITHUB_ACTIONS':'true'}),patch.object(release,'api',service): release.record_check(self.plan)
        self.assertIsNotNone(service.written)
    def test_local_check_does_not_write_to_github(self):
        service=StatusBoundary()
        with patch.dict(os.environ,{'GITHUB_ACTIONS':'false'}),patch.object(release,'api',service): release.record_check(self.plan)
        self.assertIsNone(service.written)
    def test_unrecognized_file_is_not_overwritten(self):
        service=StatusBoundary({'owner':'manual content'})
        with patch.dict(os.environ,{'GITHUB_ACTIONS':'true'}),patch.object(release,'api',service),self.assertRaises(ValueError): release.record_check(self.plan)
        self.assertIsNone(service.written)

if __name__=='__main__': unittest.main()
