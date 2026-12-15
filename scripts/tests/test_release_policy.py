"""Regressions for unsafe/unnecessary automatic publication."""
import io,os,struct,sys,tempfile,unittest,zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import release_policy as policy

DECLS='''//export StartMtProtoProxy
func StartMtProtoProxy(host *C.char, port C.int, secret *C.char, config *C.char, verbose C.int) C.int { return 0 }
//export StopMtProtoProxy
func StopMtProtoProxy() C.int { return 0 }
//export GetMtProtoProxyStatus
func GetMtProtoProxyStatus() *C.char { return nil }
//export GetAdaptiveRouteStats
func GetAdaptiveRouteStats() *C.char { return nil }
//export SetPoolSize
func SetPoolSize(size C.int) { }
//export FreeString
func FreeString(p *C.char) { }
'''

def archive(entries):
    out=io.BytesIO()
    with zipfile.ZipFile(out,'w') as z:
        for name,content in entries.items(): z.writestr(name,content)
    return out.getvalue()

class ReleasePolicyTest(unittest.TestCase):
    def test_semver_orders_numbers_and_refuses_candidates(self):
        self.assertGreater(policy.version('v1.11.10'),policy.version('1.11.9'))
        for bad in ['1.11.10-rc1','latest','1.2','../1.2.3','1.2.3\n','01.2.3']:
            with self.subTest(bad=bad),self.assertRaises(ValueError): policy.version(bad)

    def test_next_version_increases_apk_identity(self):
        self.assertEqual(('0.2.5',8),policy.next_release('0.2.4',7))
        self.assertEqual(('2.0.100',101),policy.next_release('2.0.99',100))
        for code in [0,-1,True,2100000000]:
            with self.subTest(code=code),self.assertRaises(ValueError): policy.next_release('0.2.4',code)

    def test_zip_extracts_official_archive_without_its_prefix(self):
        with tempfile.TemporaryDirectory() as temporary:
            dest=Path(temporary)/'out'
            policy.safe_extract(archive({'official-abc/native/go.mod':'module test','official-abc/LICENSE':'GPL'}),dest,strip_root=True)
            self.assertTrue((dest/'native/go.mod').is_file())
            self.assertEqual('module test',(dest/'native/go.mod').read_text())
            self.assertEqual('GPL',(dest/'LICENSE').read_text())

    def test_zip_refuses_escape_paths_before_any_write(self):
        for name in ['../escape','/absolute','C:/escape','root/../../escape','root\\..\\escape']:
            with tempfile.TemporaryDirectory() as temporary:
                dest=Path(temporary)/'out'
                with self.subTest(name=name),self.assertRaises(ValueError):
                    policy.safe_extract(archive({'safe.txt':'ok',name:'bad'}),dest)
                self.assertFalse((dest/'safe.txt').exists())

    def test_zip_refuses_symlinks_and_duplicate_files(self):
        out=io.BytesIO()
        with zipfile.ZipFile(out,'w') as z:
            info=zipfile.ZipInfo('link');info.create_system=3;info.external_attr=0o120777<<16;z.writestr(info,'/elsewhere')
        with tempfile.TemporaryDirectory() as temporary,self.assertRaises(ValueError): policy.safe_extract(out.getvalue(),Path(temporary))
        out=io.BytesIO()
        with zipfile.ZipFile(out,'w') as z:
            z.writestr('one/file','a');z.writestr('two/file','b')
        with tempfile.TemporaryDirectory() as temporary,self.assertRaises(ValueError): policy.safe_extract(out.getvalue(),Path(temporary),strip_root=True)

    def test_matching_abi_accepts_parameter_renaming(self):
        with tempfile.TemporaryDirectory() as temporary:
            old=Path(temporary)/'old';new=Path(temporary)/'new';old.mkdir();new.mkdir()
            (old/'proxy.go').write_text(DECLS);(new/'proxy.go').write_text(DECLS.replace('port C.int','anotherPort C.int'))
            policy.validate_contract(old,new)
            self.assertEqual(('C.int',),policy.signatures(new)['StopMtProtoProxy'][1])
            self.assertEqual(('*C.char','C.int','*C.char','*C.char','C.int'),policy.signatures(new)['StartMtProtoProxy'][0])

    def test_changed_abi_or_missing_export_blocks_upgrade(self):
        for changed in [DECLS.replace('port C.int','port C.longlong'),DECLS.replace('//export FreeString','//removed FreeString')]:
            with tempfile.TemporaryDirectory() as temporary:
                old=Path(temporary)/'old';new=Path(temporary)/'new';old.mkdir();new.mkdir()
                (old/'proxy.go').write_text(DECLS);(new/'proxy.go').write_text(changed)
                with self.subTest(changed=changed[-80:]),self.assertRaises(ValueError): policy.validate_contract(old,new)

    def test_elf_refuses_non_arm64_or_missing_api(self):
        for data in [b'not ELF',b'\x7fELF'+bytes(60),bytes(1000)]:
            with self.subTest(data=data[:8]),self.assertRaises(ValueError): policy.validate_elf(data)

    def test_real_pinned_native_contains_required_exports(self):
        native=Path(os.environ.get('AUTOPROXY_TEST_SOURCE',Path(__file__).resolve().parents[2]))/'app/src/main/jniLibs/arm64-v8a/libtgwsproxy.so'
        if not native.exists(): self.skipTest('Pinned native fixture not present in control repository')
        self.assertEqual(set(policy.EXPORTS),policy.validate_elf(native.read_bytes()))

    def test_unexpected_native_dependency_blocks_upgrade(self):
        native=Path(os.environ.get('AUTOPROXY_TEST_SOURCE',Path(__file__).resolve().parents[2]))/'app/src/main/jniLibs/arm64-v8a/libtgwsproxy.so'
        if not native.exists(): self.skipTest('Pinned native fixture not present')
        original=native.read_bytes();changed=original.replace(b'liblog.so\0',b'libnew.so\0')
        self.assertNotEqual(original,changed)
        with self.assertRaises(ValueError): policy.validate_dependencies(original,changed)
        policy.validate_dependencies(original,original)

    def test_reports_refuse_missing_failed_or_skipped_tests(self):
        for test_xml in [None,'<testsuite tests="2" failures="1" errors="0" skipped="0"/>','<testsuite tests="2" failures="0" errors="0" skipped="1"/>']:
            with tempfile.TemporaryDirectory() as temporary:
                root=Path(temporary);tests=root/'app/build/test-results/testDebugUnitTest';tests.mkdir(parents=True)
                reports=root/'app/build/reports';reports.mkdir(parents=True,exist_ok=True)
                (reports/'lint-results-debug.xml').write_text('<issues/>')
                if test_xml: (tests/'TEST-a.xml').write_text(test_xml)
                with self.subTest(test_xml=test_xml),self.assertRaises(ValueError): policy.verify_reports(root)

    def test_reports_refuse_lint_error_and_accept_clean_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);tests=root/'app/build/test-results/testDebugUnitTest';tests.mkdir(parents=True)
            reports=root/'app/build/reports';reports.mkdir(parents=True,exist_ok=True)
            (tests/'TEST-a.xml').write_text('<testsuite tests="58" failures="0" errors="0" skipped="0"/>')
            (reports/'lint-results-debug.xml').write_text('<issues><issue severity="Error"/></issues>')
            with self.assertRaises(ValueError): policy.verify_reports(root)
            (reports/'lint-results-debug.xml').write_text('<issues><issue severity="Warning"/></issues>')
            self.assertEqual({'tests':58,'lint_errors':0,'lint_warnings':1},policy.verify_reports(root))

if __name__=='__main__': unittest.main()
