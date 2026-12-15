"""Sign payment destinations with the APK owner's key. No network or publication."""
import argparse
import base64
import json
import os
from pathlib import Path
import subprocess
from urllib.parse import urlsplit

ROOT=Path(__file__).resolve().parent.parent
CERT='c06bee8cf3295472e225c65bc11ed81805daf22a4fe9d20ed7f1a74d4a956725'

def validate(config):
    if type(config.get('revision')) is not int or config['revision']<=0 or type(config.get('enabled')) is not bool:
        raise ValueError('Positive revision and boolean enabled required')
    if config.get('bank') not in ('SBER','TBANK') or not isinstance(config.get('url'),str):
        raise ValueError('Supported banks: SBER, TBANK')
    if config['enabled'] or config['url']:
        u=urlsplit(config['url']); host=(u.hostname or '').lower()
        roots=('sberbank.ru','sber.ru') if config['bank']=='SBER' else ('tbank.ru','tinkoff.ru')
        if u.scheme!='https' or u.port is not None or u.username is not None or u.fragment or not 1<=len(config['url'].encode('utf-8'))<=2048:
            raise ValueError('Use an HTTPS bank link without credentials, custom port or fragment')
        if host!='qr.nspk.ru' and not any(host==r or host.endswith('.'+r) for r in roots):
            raise ValueError('Payment host must match the selected bank')

def sign_config(config):
    validate(config)
    payload=json.dumps(config,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode('utf-8')
    if len(payload)>4096: raise ValueError('Configuration too large')
    env=os.environ.copy()
    if not env.get('AUTOPROXY_KEYSTORE'):
        env['AUTOPROXY_KEYSTORE']=str(ROOT/'signing/autoproxy.jks')
        password=json.loads((ROOT/'signing/credentials.json').read_text(encoding='utf-8'))['password']
        env['AUTOPROXY_STORE_PASSWORD']=password; env['AUTOPROXY_KEY_PASSWORD']=password
    jdk=Path(env.get('JAVA_HOME',ROOT/'.tools/jdk/jdk-17.0.21.1+2'))
    result=subprocess.run([str(jdk/'bin'/('java.exe' if os.name=='nt' else 'java')),str(ROOT/'scripts/SignSupport.java')],input=payload.decode('utf-8'),env=env,text=True,encoding='utf-8',capture_output=True,check=True)
    lines=result.stdout.strip().splitlines()
    if len(lines)!=2 or lines[0]!=CERT: raise ValueError('Support key must match the existing AutoProxy APK signer')
    return {'payload':base64.b64encode(payload).decode('ascii'),'signature':lines[1]}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--config',type=Path,required=True); p.add_argument('--output',type=Path,required=True)
    args=p.parse_args(); envelope=sign_config(json.loads(args.config.read_text(encoding='utf-8')))
    args.output.write_text(json.dumps(envelope,indent=2)+'\n',encoding='utf-8')
    print('Signed configuration written locally:',args.output)
