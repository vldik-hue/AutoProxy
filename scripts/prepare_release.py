"""Prepare update.json and matching APK/source assets; never uploads anything."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import zipfile

ROOT=Path(__file__).resolve().parent.parent
CERT='c06bee8cf3295472e225c65bc11ed81805daf22a4fe9d20ed7f1a74d4a956725'
REPO='vldik-hue/AutoProxy'

def verify_update_channel(output:Path, version:str):
    """Keep the frozen 0.2.4/0.2.6 updater and the stable public URL working."""
    manifest=json.loads((output/'update.json').read_text(encoding='utf-8'))
    legacy_name=f'AutoProxy-{version}-personal.apk'
    expected=f'https://github.com/{REPO}/releases/download/v{version}/{legacy_name}'
    if not re.fullmatch(r'https://github\.com/'+REPO+r'/releases/download/[A-Za-z0-9._-]+/AutoProxy-[A-Za-z0-9._-]+-personal\.apk',expected):
        raise ValueError('Release URL is incompatible with installed updaters')
    digest=hashlib.sha256((output/'AutoProxy.apk').read_bytes()).hexdigest()
    if manifest.get('versionName')!=version or manifest.get('downloadUrl')!=expected or manifest.get('sha256')!=digest:
        raise ValueError('Update metadata is incompatible with installed updaters')
    if hashlib.sha256((output/legacy_name).read_bytes()).hexdigest()!=digest:
        raise ValueError('Stable and legacy APK names must contain the same APK')
    return manifest


def prepare(apk:Path, source:Path, output:Path, support_config:Path|None=None):
    sdk=Path(os.environ.get('ANDROID_HOME',os.environ.get('ANDROID_SDK_ROOT',ROOT/'.tools/sdk')))
    java=Path(os.environ.get('JAVA_HOME',ROOT/'.tools/jdk/jdk-17.0.21.1+2'))/'bin'/('java.exe' if os.name=='nt' else 'java')
    build=sdk/'build-tools/36.0.0'
    signed=subprocess.run([str(java),'-jar',str(build/'lib/apksigner.jar'),'verify','--verbose','--print-certs',str(apk)],check=True,text=True,capture_output=True).stdout
    cert=re.search(r'Signer #1 certificate SHA-256 digest: ([0-9a-f]+)',signed)
    if cert is None or cert[1]!=CERT or 'Signer #2 certificate' in signed:
        raise ValueError('APK must use the existing AutoProxy personal signing identity')
    badging=subprocess.run([str(build/('aapt.exe' if os.name=='nt' else 'aapt')),'dump','badging',str(apk)],check=True,text=True,capture_output=True).stdout
    package=re.search(r"package: name='([^']+)' versionCode='(\d+)' versionName='([^']+)'",badging)
    if package is None or package[1]!='io.github.vldik.autoproxy': raise ValueError('Wrong package')
    version=package[3]
    if not re.fullmatch(r'[0-9][0-9A-Za-z.+-]{0,39}',version): raise ValueError('Invalid version')
    if not re.search(r"native-code: 'arm64-v8a'\s*$",badging,re.M): raise ValueError('Expected ARM64-only APK')
    min_sdk=int(re.search(r"sdkVersion:'(\d+)'",badging)[1])
    with zipfile.ZipFile(source) as archive:
        paths=archive.namelist()
        if f'versionName = "{version}"' not in archive.read('app/build.gradle.kts').decode('utf-8'):
            raise ValueError('Source version does not match the APK')
        if not any(p.endswith('vendor/tgwsproxy-upstream/native/go.mod') for p in paths):
            # Upstream stores its Go module one level deeper in some snapshots.
            if not any('vendor/tgwsproxy-upstream/' in p and p.endswith('/go.mod') for p in paths): raise ValueError('Missing corresponding native source')
        if 'LICENSE' not in paths: raise ValueError('Missing GPL license')
        if any(any(part in ('signing','.tools','.research','.git','__pycache__') for part in Path(p).parts) or p.endswith(('.jks','.keystore','credentials.json')) for p in paths):
            raise ValueError('Private or generated files in source archive')
        texts={name:archive.read(original) for original,name in [('docs/QUICK_START.md','INSTALL.txt'),('docs/CHANGELOG.md','CHANGELOG.txt'),('LICENSE','LICENSE')]}
    # Keep the asset name stable so /releases/latest/download/AutoProxy.apk
    # continues to work across releases; version identity stays in the tag and APK.
    name='AutoProxy.apk'
    output.mkdir(parents=True,exist_ok=True)
    target=output/name
    if target.resolve()!=apk.resolve(): shutil.copy2(apk,target)
    legacy_name=f'AutoProxy-{version}-personal.apk'
    legacy_target=output/legacy_name
    if legacy_target.resolve()!=apk.resolve(): shutil.copy2(apk,legacy_target)
    source_target=output/f'AutoProxy-{version}-source.zip'
    if source_target.resolve()!=source.resolve(): shutil.copy2(source,source_target)
    manifest={'versionCode':int(package[2]),'versionName':version,'downloadUrl':f'https://github.com/{REPO}/releases/download/v{version}/{legacy_name}',
        'sha256':hashlib.sha256(apk.read_bytes()).hexdigest(),'signingCertificateSha256':cert[1],'minSdk':min_sdk,'abi':'arm64-v8a'}
    with zipfile.ZipFile(apk) as archive:
        config=json.loads(support_config.read_text(encoding='utf-8') if support_config else archive.read('assets/support-default.json').decode('utf-8'))
    from support_config import sign_config
    manifest['support']=sign_config(config)
    (output/'update.json').write_text(json.dumps(manifest,indent=2)+'\n',encoding='utf-8')
    verify_update_channel(output,version)
    for name,data in texts.items():
        (output/name).write_bytes(data)
    assets=[target,legacy_target,source_target,output/'update.json',output/'INSTALL.txt',output/'CHANGELOG.txt',output/'LICENSE']
    (output/'SHA256SUMS.txt').write_text(''.join(hashlib.sha256(path.read_bytes()).hexdigest()+'  '+path.name+'\n' for path in assets),encoding='utf-8')
    # A self-contained bundle for manual distribution, including corresponding source.
    with zipfile.ZipFile(output.parent/f'AutoProxy-{version}-for-users.zip','w',zipfile.ZIP_DEFLATED) as archive:
        for path in [*assets,output/'SHA256SUMS.txt']: archive.write(path,path.name)
    print('Prepared version:',version,'APK SHA-256:',manifest['sha256'],'Support revision:',config['revision'])
    print('Prepared locally:',output)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apk',type=Path,required=True)
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--support-config',type=Path,help='Use revised signed bank settings without rebuilding the APK')
    args=parser.parse_args()
    prepare(args.apk,args.source,args.output,args.support_config)
