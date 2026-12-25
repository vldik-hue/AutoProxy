"""GitHub Actions controller: inspect, validate, build and publish a core upgrade.

No secret is needed for discovery or native validation. The signing key is only
provided to the build/package steps, outside the source checkout.
"""
from pathlib import Path
import argparse,base64,datetime,hashlib,io,json,os,re,shutil,subprocess,sys,time,urllib.error,urllib.parse,urllib.request,zipfile
from release_policy import version,next_release,safe_extract,validate_contract,validate_elf,validate_dependencies,verify_reports
from prepare_release import verify_update_channel

CONTROL=Path(__file__).resolve().parents[1]
REPO='vldik-hue/AutoProxy'
UPSTREAM='Regstar2/tg-ws-proxy-android'
CERT='c06bee8cf3295472e225c65bc11ed81805daf22a4fe9d20ed7f1a74d4a956725'
UPSTREAM_CERT='ae55265059933a7b495bd57bc571d294a1850609f56e89117eddf682faae2c6d'
HOSTS={'github.com','api.github.com','codeload.github.com','release-assets.githubusercontent.com','objects.githubusercontent.com'}

def allowed_url(url):
    u=urllib.parse.urlsplit(url)
    if u.scheme!='https' or u.hostname not in HOSTS or u.username or u.password or u.port not in (None,443):
        raise ValueError('Untrusted release URL')

class Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        allowed_url(newurl)
        result=super().redirect_request(req,fp,code,msg,headers,newurl)
        if result is not None: result.remove_header('Authorization')
        return result

def download(url,limit=128*1024*1024,expected=None):
    allowed_url(url)
    request=urllib.request.Request(url,headers={'User-Agent':'AutoProxy-auto-release'})
    with urllib.request.build_opener(Redirects()).open(request,timeout=60) as response:
        data=response.read(limit+1)
    if len(data)>limit: raise ValueError('Download exceeded limit')
    if expected and hashlib.sha256(data).hexdigest()!=expected: raise ValueError('Release asset checksum mismatch')
    return data

def api(method,path,data=None,body=None,kind='application/json'):
    url=path if path.startswith('https://') else 'https://api.github.com'+path
    u=urllib.parse.urlsplit(url)
    if u.scheme!='https' or u.hostname not in ('api.github.com','uploads.github.com'): raise ValueError('Untrusted API URL')
    headers={'User-Agent':'AutoProxy-auto-release','Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'}
    token=os.environ.get('GITHUB_TOKEN')
    if token: headers['Authorization']='Bearer '+token
    if data is not None: body=json.dumps(data).encode('utf-8')
    if body is not None: headers['Content-Type']=kind
    request=urllib.request.Request(url,data=body,headers=headers,method=method)
    # GitHub API calls do not need redirects; never send credentials to downloads.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs): raise ValueError('Unexpected API redirect')
    with urllib.request.build_opener(NoRedirect()).open(request,timeout=90) as response:
        content=response.read(2*1024*1024+1)
    if len(content)>2*1024*1024: raise ValueError('API response too large')
    return json.loads(content) if content else None

def asset(release,name):
    found=[a for a in release['assets'] if a['name']==name and a['state']=='uploaded']
    if len(found)!=1: raise ValueError('Missing or ambiguous release asset: '+name)
    value=found[0]
    if not re.fullmatch(r'sha256:[0-9a-f]{64}',value.get('digest') or ''): raise ValueError('GitHub asset digest missing: '+name)
    prefix='https://github.com/'+release['html_url'].split('github.com/',1)[1].split('/releases/',1)[0]+'/releases/download/'
    if not value['browser_download_url'].startswith(prefix): raise ValueError('Unexpected asset repository')
    return value

def asset_bytes(release,name,limit=128*1024*1024):
    value=asset(release,name)
    if not 0<value['size']<=limit: raise ValueError('Invalid release asset size')
    data=download(value['browser_download_url'],limit,value['digest'][7:])
    if len(data)!=value['size']: raise ValueError('Incomplete release asset')
    return data

def save(path,value):
    Path(path).parent.mkdir(parents=True,exist_ok=True)
    Path(path).write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')

def summary(text):
    print(text,flush=True)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'],'a',encoding='utf-8') as output: output.write(text+'\n\n')

def record_check(plan):
    if os.environ.get('GITHUB_ACTIONS')!='true': return
    path='/repos/'+REPO+'/contents/ci/upstream-check.json'
    previous=None
    try: previous=api('GET',path)
    except urllib.error.HTTPError as error:
        if error.code!=404: raise
    if previous:
        old=json.loads(base64.b64decode(previous['content']))
        if old.get('schema')!='autoproxy-core-check-v1': raise ValueError('Refusing to overwrite unrelated status file')
    status={'schema':'autoproxy-core-check-v1','checked_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),'phase':'discovery','autoproxy_version':plan['manifest']['versionName'],'embedded_core':plan['current_core']['version'],'upstream_version':plan['upstream_release']['tag_name'].removeprefix('v'),'update_available':plan['upgrade'],'workflow_run':os.environ.get('GITHUB_RUN_ID')}
    data={'message':'Record upstream release check','content':base64.b64encode((json.dumps(status,indent=2)+'\n').encode('utf-8')).decode('ascii')}
    if previous: data['sha']=previous['sha']
    api('PUT',path,data)

def extract_current(release,manifest,work):
    name='AutoProxy-'+manifest['versionName']+'-source.zip'
    if work.exists() and any(work.iterdir()): raise ValueError('Workspace must be empty')
    safe_extract(asset_bytes(release,name,256*1024*1024),work)
    build=(work/'app/build.gradle.kts').read_text(encoding='utf-8')
    if f'versionName = "{manifest["versionName"]}"' not in build: raise ValueError('Published source version mismatch')
    if not (work/'LICENSE').is_file(): raise ValueError('Source license missing')
    return json.loads((work/'docs/native-provenance.json').read_text(encoding='utf-8'))

def check(work,plan_file,verify=False,app_patch=False):
    current=api('GET','/repos/'+REPO+'/releases/latest')
    upstream=api('GET','/repos/'+UPSTREAM+'/releases/latest')
    if current['draft'] or current['prerelease'] or upstream['draft'] or upstream['prerelease']: raise ValueError('Published releases required')
    manifest=json.loads(asset_bytes(current,'update.json',65536))
    app_version=version(manifest['versionName']);core_version=version(upstream['tag_name'])
    if current['tag_name']!='v'+manifest['versionName'] or manifest['signingCertificateSha256']!=CERT: raise ValueError('Current release identity mismatch')
    current_core=manifest.get('upstream')
    extracted=False
    if not current_core:
        current_core=extract_current(current,manifest,work);extracted=True
    if current_core['upstream']!=UPSTREAM: raise ValueError('Unexpected core project')
    if app_patch and manifest['versionName']!='0.2.6':
        raise ValueError('UI patch requires exact base 0.2.6; latest was not changed')
    upgrade=not app_patch and core_version>version(current_core['version'])
    build=upgrade or verify or app_patch
    if build and not extracted: extract_current(current,manifest,work)
    name,code=next_release(manifest['versionName'],manifest['versionCode']) if upgrade or app_patch else (manifest['versionName'],manifest['versionCode'])
    plan={'base_release':current,'manifest':manifest,'upstream_release':upstream,'current_core':current_core,'upgrade':upgrade,'build':build,'publish':(upgrade or app_patch) and not verify,'app_patch':app_patch,'versionName':name,'versionCode':code}
    save(plan_file,plan)
    record_check(plan)
    if os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'],'a',encoding='utf-8') as output:
            output.write('build='+str(build).lower()+'\npublish='+str(plan['publish']).lower()+'\n')
    summary(f'AutoProxy {manifest["versionName"]}; встроенное ядро {current_core["version"]}; официальный latest {upstream["tag_name"]}. '+('Подготовка обновления.' if upgrade else 'Нового релиза ядра нет.')+(' Проверочный запуск сборки без публикации.' if verify else ''))

def tools():
    sdk=Path(os.environ.get('ANDROID_HOME',os.environ.get('ANDROID_SDK_ROOT',CONTROL/'.tools/sdk')))
    build=sdk/'build-tools/36.0.0'
    java=Path(os.environ.get('JAVA_HOME',CONTROL/'.tools/jdk/jdk-17.0.21.1+2'))/'bin'/('java.exe' if os.name=='nt' else 'java')
    if not java.is_file(): java=Path(shutil.which('java') or 'java')
    return java,build

def apk_identity(path,certificate):
    java,build=tools()
    output=subprocess.check_output([str(java),'-jar',str(build/'lib/apksigner.jar'),'verify','--print-certs',str(path)],text=True,encoding='utf-8')
    signers=re.findall(r'Signer #\d+ certificate SHA-256 digest: ([0-9a-f]+)',output)
    if signers!=[certificate]: raise ValueError('Unexpected APK certificate')
    badging=subprocess.check_output([str(build/('aapt.exe' if os.name=='nt' else 'aapt')),'dump','badging',str(path)],text=True,encoding='utf-8')
    if not re.search(r"native-code: 'arm64-v8a'\s*$",badging,re.M): raise ValueError('ARM64-only APK required')
    return badging

def verify_support(work,manifest):
    config=manifest.get('support')
    if not config: raise ValueError('Signed support settings missing')
    folder=work/'.tools';folder.mkdir(parents=True,exist_ok=True)
    payload=base64.b64decode(config['payload'],validate=True);signature=base64.b64decode(config['signature'],validate=True)
    if len(payload)>4096 or len(signature)>1024: raise ValueError('Support envelope too large')
    (folder/'support-payload').write_bytes(payload);(folder/'support-signature').write_bytes(signature)
    java,_=tools()
    subprocess.run([str(java),str(CONTROL/'scripts/VerifySupport.java'),str(CONTROL/'ci/autoproxy-signing-cert.pem'),str(folder/'support-payload'),str(folder/'support-signature')],check=True)
    sys.path.insert(0,str(CONTROL/'scripts'))
    from support_config import validate
    config=json.loads(payload);validate(config)
    save(work/'app/src/main/assets/support-default.json',config)

def validate_runtime_interface(work,source):
    go_text='\n'.join(p.read_text(encoding='utf-8') for p in Path(source).rglob('*.go') if not p.name.endswith('_test.go'))
    policy=(work/'app/src/main/java/io/github/vldik/autoproxy/NativePolicy.kt').read_text(encoding='utf-8')
    keys=set(re.findall(r'add\("@([a-z0-9_]+)=',policy))
    if not keys or any('"'+key+'"' not in go_text for key in keys) or any(key+'=' not in go_text for key in ['bytes_down','actual_backend','active','last_error']):
        raise ValueError('Runtime configuration or status interface changed')

def stage(work,plan_file):
    plan=json.loads(plan_file.read_text(encoding='utf-8'))
    if not plan['build']: return
    manifest=plan['manifest'];current=plan['base_release']
    # Check the exact previous APK before trusting its corresponding source.
    if not manifest['downloadUrl'].startswith('https://github.com/'+REPO+'/releases/download/'+current['tag_name']+'/'): raise ValueError('Foreign base APK')
    previous=work/'.tools/base.apk';previous.parent.mkdir(exist_ok=True)
    previous.write_bytes(download(manifest['downloadUrl'],expected=manifest['sha256']))
    base_badging=apk_identity(previous,CERT)
    if f"versionCode='{manifest['versionCode']}' versionName='{manifest['versionName']}'" not in base_badging: raise ValueError('Base APK version mismatch')
    core_path=work/'app/src/main/jniLibs/arm64-v8a/libtgwsproxy.so'
    with zipfile.ZipFile(previous) as archive:
        if archive.read('lib/arm64-v8a/libtgwsproxy.so')!=core_path.read_bytes(): raise ValueError('Source/native mismatch')
    verify_support(work,manifest)
    validate_contract(work/'vendor/tgwsproxy-upstream/native',work/'vendor/tgwsproxy-upstream/native')
    validate_runtime_interface(work,work/'vendor/tgwsproxy-upstream/native')
    if plan['upgrade']:
        release=plan['upstream_release'];tag=release['tag_name'];core_name=tag.removeprefix('v')
        upstream_apk=asset_bytes(release,f'TgWsProxy-Android-v{core_name}-arm64-v8a.apk')
        native_apk=work/'.tools/upstream.apk';native_apk.write_bytes(upstream_apk)
        upstream_badging=apk_identity(native_apk,UPSTREAM_CERT)
        if int(re.search(r"sdkVersion:'(\d+)'",upstream_badging)[1])>26: raise ValueError('Core requires a newer Android API')
        ref=api('GET','/repos/'+UPSTREAM+'/git/ref/tags/'+urllib.parse.quote(tag,safe=''))['object']
        for _ in range(3):
            if ref['type']=='commit': break
            if ref['type']!='tag': raise ValueError('Unexpected upstream reference')
            ref=api('GET','/repos/'+UPSTREAM+'/git/tags/'+ref['sha'])['object']
        if ref['type']!='commit' or not re.fullmatch('[0-9a-f]{40}',ref['sha']): raise ValueError('Unresolved core commit')
        new_source=work/'.tools/upstream-source'
        safe_extract(download('https://api.github.com/repos/'+UPSTREAM+'/zipball/'+ref['sha'],256*1024*1024),new_source,strip_root=True)
        old_source=work/'vendor/tgwsproxy-upstream'
        if not (new_source/'LICENSE').is_file() or (new_source/'LICENSE').read_bytes()!=(old_source/'LICENSE').read_bytes():
            raise ValueError('Upstream license changed; review before redistribution')
        validate_contract(old_source/'native',new_source/'native')
        validate_runtime_interface(work,new_source/'native')
        with zipfile.ZipFile(io.BytesIO(upstream_apk)) as archive: native=archive.read('lib/arm64-v8a/libtgwsproxy.so')
        validate_elf(native)
        validate_dependencies(core_path.read_bytes(),native)
        provenance={'upstream':UPSTREAM,'version':core_name,'commit':ref['sha'],'apk_sha256':hashlib.sha256(upstream_apk).hexdigest(),'library_sha256':hashlib.sha256(native).hexdigest(),'abi':'arm64-v8a','library_modified':False,'upstream_certificate_sha256':UPSTREAM_CERT}
        # Removal is confined to the validated source workspace, never the checkout.
        vendor=(work/'vendor/tgwsproxy-upstream').resolve()
        if not vendor.is_relative_to(work.resolve()) or vendor==work.resolve(): raise ValueError('Unsafe vendor target')
        shutil.rmtree(vendor);shutil.copytree(new_source,vendor)
        core_path.write_bytes(native);save(work/'docs/native-provenance.json',provenance)
        native_script=work/'scripts/prepare_native.py'
        text=native_script.read_text(encoding='utf-8')
        for key,value in [('APK_SHA',provenance['apk_sha256']),('LIB_SHA',provenance['library_sha256']),('COMMIT',provenance['commit']),('URL',asset(release,f'TgWsProxy-Android-v{core_name}-arm64-v8a.apk')['browser_download_url'])]:
            text,count=re.subn(r'(?m)^'+key+r"='[^']*'",lambda m:key+'='+repr(value),text)
            if count!=1: raise ValueError('Pinned native script format changed')
        text=text.replace(plan['current_core']['version'],core_name);native_script.write_text(text,encoding='utf-8')
        for name in ['NativeEngine.kt','MainActivity.kt','GoCore.kt']:
            path=work/'app/src/main/java/io/github/vldik/autoproxy'/name
            path.write_text(path.read_text(encoding='utf-8').replace(plan['current_core']['version'],core_name),encoding='utf-8')
        build=work/'app/build.gradle.kts';text=build.read_text(encoding='utf-8')
        text=text.replace('versionName = "'+manifest['versionName']+'"','versionName = "'+plan['versionName']+'"')
        text,count=re.subn(r'(gradleProperty\("versionCode"\)\.orElse\(")\d+("\))',lambda m:m[1]+str(plan['versionCode'])+m[2],text)
        if count!=1: raise ValueError('Version code format changed')
        build.write_text(text,encoding='utf-8')
        builder=work/'scripts/build.py';text=builder.read_text(encoding='utf-8')
        text,count=re.subn(r"(add_argument\('--version-code', type=int, default=)\d+",lambda m:m[1]+str(plan['versionCode']),text)
        if count!=1: raise ValueError('Build default version format changed')
        builder.write_text(text,encoding='utf-8')
        quick=work/'docs/QUICK_START.md'
        quick_text=re.sub(r'AutoProxy-\d+\.\d+\.\d+(?:-personal)?\.apk','AutoProxy.apk',quick.read_text(encoding='utf-8'))
        quick_text=re.sub(r'Сейчас канал релизов ещё не опубликован:[^\n]*','Канал обновлений опубликован: https://github.com/'+REPO+'/releases/latest . Наличие новой версии можно проверить в AutoProxy в блоке «Обновления».',quick_text)
        quick.write_text(quick_text,encoding='utf-8')
        notices=work/'THIRD_PARTY_NOTICES.md';text=notices.read_text(encoding='utf-8')
        text=text.replace('Regstar2 TgWsProxy '+plan['current_core']['version'],'Regstar2 TgWsProxy '+core_name).replace('/releases/tag/v'+plan['current_core']['version'],'/releases/tag/v'+core_name)
        text=text.replace('Corresponding source commit: '+plan['current_core']['commit'],'Corresponding source commit: '+ref['sha'])
        text=re.sub(r'AutoProxy [0-9]+\.[0-9]+\.[0-9]+ includes the unmodified ARM64 libtgwsproxy.so','AutoProxy '+plan['versionName']+' includes the unmodified ARM64 libtgwsproxy.so',text,count=1)
        notices.write_text(text,encoding='utf-8')
        changelog=work/'docs/CHANGELOG.md';text=changelog.read_text(encoding='utf-8')
        note=f'## {plan["versionName"]} — автоматическое обновление ядра\n\n- Сетевое ядро Regstar2 TgWsProxy обновлено до {core_name}; исходники точного commit приложены.\n- Подпись приложения и пользовательские настройки сохраняются.\n- Сборочные проверки выполнены; этот автоматический выпуск не испытан на телефоне разработчиком.\n\n'
        head,separator,tail=text.partition('\n')
        changelog.write_text(head+'\n\n'+note+tail.lstrip('\n'),encoding='utf-8')
        readme=work/'README.md';text=readme.read_text(encoding='utf-8')
        text=re.sub(r'\A# AutoProxy[^\n]*','# AutoProxy '+plan['versionName'],text,count=1)
        readme.write_text(text,encoding='utf-8')
    if plan.get('app_patch'):
        patch=CONTROL/'patches/app-0.2.7.patch'
        for extra in (['--dry-run'],[]):
            subprocess.run(['patch','-p1','--batch','--forward',*extra,'-i',str(patch)],cwd=work,check=True)
        build_text=(work/'app/build.gradle.kts').read_text(encoding='utf-8')
        if f'versionName = "{plan["versionName"]}"' not in build_text: raise ValueError('UI patch version mismatch')
    validate_elf(core_path.read_bytes())
    # Copy only reviewed automation helpers, never any deployment credentials.
    for name in ['prepare_release.py','support_config.py','SignSupport.java','VerifySupport.java','release_policy.py','auto_release.py']:
        shutil.copy2(CONTROL/'scripts'/name,work/'scripts'/name)
    shutil.copytree(CONTROL/'scripts/tests',work/'scripts/tests',dirs_exist_ok=True,ignore=shutil.ignore_patterns('__pycache__'))
    shutil.copytree(CONTROL/'ci',work/'ci',dirs_exist_ok=True)
    (work/'.github/workflows').mkdir(parents=True,exist_ok=True)
    shutil.copy2(CONTROL/'.github/workflows/upstream-auto.yml',work/'.github/workflows/upstream-auto.yml')
    summary('Проверки происхождения ядра, ARM64 и интерфейса выполнены. Подготовлена '+plan['versionName']+'.')

def source_zip(work,path):
    include=['app/src','app/build.gradle.kts','scripts','ci','vendor','gradle','gradlew','gradlew.bat','build.gradle.kts','settings.gradle.kts','gradle.properties','.github','README.md','LICENSE','THIRD_PARTY_NOTICES.md','docs','.gitignore']
    with zipfile.ZipFile(path,'w',zipfile.ZIP_DEFLATED) as archive:
        for entry in include:
            base=work/entry
            for item in sorted(base.rglob('*')) if base.is_dir() else [base]:
                if item.is_file() and '__pycache__' not in item.parts and item.suffix!='.pyc': archive.write(item,item.relative_to(work))

def package(work,plan_file):
    plan=json.loads(plan_file.read_text(encoding='utf-8'))
    reports=verify_reports(work)
    apk=work/f'dist/AutoProxy-{plan["versionName"]}-personal.apk'
    badging=apk_identity(apk,CERT)
    if f"versionCode='{plan['versionCode']}' versionName='{plan['versionName']}'" not in badging: raise ValueError('New APK identity mismatch')
    provenance=json.loads((work/'docs/native-provenance.json').read_text())
    record={**reports,'versionName':plan['versionName'],'versionCode':plan['versionCode'],'upstream':provenance,'apk_sha256':hashlib.sha256(apk.read_bytes()).hexdigest(),'certificate_sha256':CERT,'arm64_runtime_executed':False,'phone_tested':False,'workflow_run':os.environ.get('GITHUB_RUN_ID')}
    save(work/'docs/auto-release-verification.json',record)
    source=work/f'dist/AutoProxy-{plan["versionName"]}-source.zip'
    source_zip(work,source)
    from prepare_release import prepare
    output=work/'dist/automatic-release';prepare(apk,source,output)
    meta=json.loads((output/'update.json').read_text());meta['upstream']=provenance
    save(output/'update.json',meta)
    verify_update_channel(output,plan['versionName'])
    assets=[p for p in sorted(output.iterdir()) if p.name!='SHA256SUMS.txt']
    (output/'SHA256SUMS.txt').write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.name+'\n' for p in assets),encoding='utf-8')
    plan['output']=str(output);plan['verification']=record;save(plan_file,plan)
    summary(f'Подписанная сборка {plan["versionName"]}: {reports["tests"]} JVM-тестов, lint без ошибок, подпись и соответствующие исходники проверены. ARM64 runtime на телефоне этим запуском не испытан.')

def build_project(work,plan_file):
    plan=json.loads(plan_file.read_text(encoding='utf-8'))
    if not plan['build']: return
    if type(plan['versionCode']) is not int or not 0<plan['versionCode']<=2100000000: raise ValueError('Invalid planned version code')
    subprocess.run([sys.executable,str(work/'scripts/build.py'),'--version-code',str(plan['versionCode'])],cwd=work,check=True)

def publish(work,plan_file):
    plan=json.loads(plan_file.read_text(encoding='utf-8'))
    if not plan['publish']: summary('Проверочная сборка завершена; ничего не опубликовано.');return
    output=Path(plan['output']);latest=api('GET','/repos/'+REPO+'/releases/latest')
    if latest['id']!=plan['base_release']['id']: raise ValueError('Latest changed during build; retry against the new base')
    files=sorted(output.iterdir());checks={}
    for line in (output/'SHA256SUMS.txt').read_text().splitlines():
        digest,name=line.split(maxsplit=1)
        if Path(name).name!=name or hashlib.sha256((output/name).read_bytes()).hexdigest()!=digest: raise ValueError('Prepared artifact changed')
        checks[name]=digest
    required={'AutoProxy.apk','AutoProxy-'+plan['versionName']+'-personal.apk','AutoProxy-'+plan['versionName']+'-source.zip','update.json','LICENSE','INSTALL.txt','CHANGELOG.txt'}
    if set(checks)!=required or {p.name for p in files}!=required|{'SHA256SUMS.txt'}: raise ValueError('Incomplete release files or corresponding source')
    metadata=verify_update_channel(output,plan['versionName'])
    v=plan['versionName'];core=plan['verification']['upstream']['version']
    body=f'**[⬇ Скачать AutoProxy для Android (APK)](https://github.com/{REPO}/releases/download/v{v}/AutoProxy.apk)**\n\nБесплатный прокси для Telegram. Android 8.0+, ARM64.\n\nУстановите APK поверх прежней версии → «Подключить» → «Добавить прокси в Telegram». Настройки сохраняются.\n\nОбновлено сетевое ядро до {core}.\n\n<details>\n<summary>Исходники и сведения о проверках</summary>\n\n[Соответствующий исходный код и GPL](https://github.com/{REPO}/releases/download/v{v}/AutoProxy-{v}-source.zip). Для установки архив не требуется.\n\nАвтоматическая сборка прошла {plan["verification"]["tests"]} JVM-тестов, lint и проверку подписи. На реальном телефоне этот выпуск не испытан. Соединение зависит от сети; Android может задерживать фоновые окна.\n\nЯдро: https://github.com/{UPSTREAM}/releases/tag/v{core}\n\n</details>\n\n<!-- AutoProxy automatic run {os.environ.get("GITHUB_RUN_ID","local")} -->'
    if plan.get('app_patch'):
        body=body.replace(f'Обновлено сетевое ядро до {core}.','Кнопка поддержки перенесена сразу под добавление прокси в Telegram. Обновления и диагностика расположены ниже. Режимы названы «На 30 минут» и «Постоянно». Сетевое ядро '+core+' не изменено.').replace('Android может задерживать фоновые окна.','Android может задерживать выключение таймера в глубоком сне.')
    release=None
    try:
        release=api('POST','/repos/'+REPO+'/releases',{'tag_name':'v'+v,'name':'AutoProxy '+v,'body':body,'draft':True,'prerelease':False})
        upload=release['upload_url'].split('{')[0]
        for file in files:
            kind='application/vnd.android.package-archive' if file.suffix=='.apk' else 'application/zip' if file.suffix=='.zip' else 'application/json' if file.suffix=='.json' else 'text/plain'
            data=file.read_bytes();value=api('POST',upload+'?name='+urllib.parse.quote(file.name),body=data,kind=kind)
            if value['state']!='uploaded' or value['size']!=len(data) or value.get('digest')!='sha256:'+hashlib.sha256(data).hexdigest(): raise ValueError('Uploaded artifact mismatch')
        # Do not supersede a manual release that arrived during upload.
        if api('GET','/repos/'+REPO+'/releases/latest')['id']!=plan['base_release']['id']: raise ValueError('Latest changed during upload')
        release=api('PATCH','/repos/'+REPO+'/releases/'+str(release['id']),{'draft':False,'make_latest':'true'})
    except Exception:
        if release:
            status=api('GET','/repos/'+REPO+'/releases/'+str(release['id']))
            if status['draft'] and status['body']==body:
                api('DELETE','/repos/'+REPO+'/releases/'+str(release['id']))
        raise
    url='https://github.com/'+REPO+'/releases/latest/download/AutoProxy.apk'
    error=None
    for attempt in range(4):
        try:
            public=json.loads(download('https://github.com/'+REPO+'/releases/latest/download/update.json',65536))
            if public!=metadata: raise ValueError('Public feed does not match verified update metadata')
            download(public['downloadUrl'],expected=public['sha256'])
            download(url,expected=public['sha256'])
            error=None;break
        except (urllib.error.URLError,TimeoutError,ValueError) as caught:
            error=caught
            if attempt<3: time.sleep(15)
    if error: raise error
    summary('Опубликован AutoProxy '+v+'; публичное скачивание и SHA-256 проверены. Постоянная ссылка: '+url)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=['check','stage','build','package','publish'])
    parser.add_argument('--work',type=Path,required=True);parser.add_argument('--plan',type=Path,required=True)
    parser.add_argument('--verify-build',action='store_true')
    parser.add_argument('--app-patch',action='store_true')
    args=parser.parse_args()
    if args.mode=='check': check(args.work.resolve(),args.plan,args.verify_build,args.app_patch)
    elif args.mode=='stage': stage(args.work.resolve(),args.plan)
    elif args.mode=='build': build_project(args.work.resolve(),args.plan)
    elif args.mode=='package': package(args.work.resolve(),args.plan)
    else: publish(args.work.resolve(),args.plan)
