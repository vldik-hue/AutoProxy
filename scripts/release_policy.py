"""Validation policy for automatic AutoProxy core upgrades."""
from pathlib import Path,PurePosixPath
import io,re,stat,struct,zipfile
import xml.etree.ElementTree as ET

EXPORTS=('StartMtProtoProxy','StopMtProtoProxy','GetMtProtoProxyStatus','GetAdaptiveRouteStats','SetPoolSize','FreeString')

def validate_dependencies(old,new):
    def needed(data):
        validate_elf(data)
        offset=struct.unpack_from('<Q',data,40)[0];count=struct.unpack_from('<H',data,60)[0]
        sections=[struct.unpack_from('<IIQQQQIIQQ',data,offset+i*64) for i in range(count)]
        result=set()
        for section in sections:
            if section[1]!=6: continue
            if section[6]>=count or section[4]+section[5]>len(data) or section[5]%16: raise ValueError('Invalid ELF dynamic table')
            strings=sections[section[6]];table=data[strings[4]:strings[4]+strings[5]]
            for at in range(section[4],section[4]+section[5],16):
                tag,name=struct.unpack_from('<qQ',data,at)
                if tag==1:
                    end=table.find(b'\0',name)
                    if name>=len(table) or end<0: raise ValueError('Invalid ELF dependency')
                    result.add(table[name:end].decode('ascii'))
        return result
    if not needed(new)<=needed(old): raise ValueError('Core added unsupported native dependencies')

def version(value):
    if not isinstance(value,str) or not re.fullmatch(r'v?(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})',value):
        raise ValueError('Expected a published numeric X.Y.Z version')
    return tuple(map(int,value.removeprefix('v').split('.')))

def next_release(name,code):
    major,minor,patch=version(name)
    if type(code) is not int or not 0<code<2100000000: raise ValueError('Invalid Android versionCode')
    return f'{major}.{minor}.{patch+1}',code+1

def safe_extract(data,destination,strip_root=False):
    destination=Path(destination).resolve()
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries=archive.infolist()
        if len(entries)>20000 or sum(i.file_size for i in entries)>512*1024*1024: raise ValueError('Source archive too large')
        checked=[]; seen=set(); prefixes=set()
        for entry in entries:
            name=entry.filename.rstrip('/')
            if not name or name.startswith('/') or '\\' in name or ':' in name or any(p in ('','..','.') for p in name.split('/')):
                raise ValueError('Unsafe archive path')
            parts=PurePosixPath(name).parts
            if any(p in ('.git','signing') or p.endswith(('.jks','.keystore')) for p in parts): raise ValueError('Private path in archive')
            mode=entry.external_attr>>16
            if stat.S_ISLNK(mode) or stat.S_IFMT(mode) not in (0,stat.S_IFREG,stat.S_IFDIR): raise ValueError('Nonregular archive entry')
            if strip_root:
                prefixes.add(parts[0]);parts=parts[1:]
                if not parts:
                    if not entry.is_dir(): raise ValueError('Missing archive root directory')
                    continue
            path=destination.joinpath(*parts).resolve()
            if not path.is_relative_to(destination): raise ValueError('Archive escape')
            key=str(path).casefold()
            if key in seen: raise ValueError('Duplicate archive path')
            seen.add(key);checked.append((entry,path,mode))
        if strip_root and len(prefixes)!=1: raise ValueError('Expected one archive root')
        # Validate every path before writing anything.
        for entry,path,mode in checked:
            if entry.is_dir(): path.mkdir(parents=True,exist_ok=True)
            else:
                path.parent.mkdir(parents=True,exist_ok=True)
                with path.open('xb') as output: output.write(archive.read(entry))
                if mode&0o111: path.chmod(0o755)

def signatures(root):
    found={}
    for path in Path(root).rglob('*.go'):
        if path.name.endswith('_test.go'): continue
        text=path.read_text(encoding='utf-8')
        for name in EXPORTS:
            pattern=r'//export\s+'+name+r'\s*\nfunc\s+'+name+r'\s*\(([^)]*)\)\s*([^\n{]*)\s*\{'
            match=re.search(pattern,text)
            if match:
                if name in found: raise ValueError('Duplicate C ABI declaration')
                args=tuple(p.strip().split()[-1] for p in match[1].split(',') if p.strip())
                result=tuple(match[2].strip().split())
                found[name]=(args,result)
    if set(found)!=set(EXPORTS): raise ValueError('Missing required C ABI declaration')
    return found

def validate_contract(old,new):
    if signatures(old)!=signatures(new): raise ValueError('Core C ABI changed; manual adaptation required')

def validate_elf(data):
    try:
        if len(data)<64 or data[:6]!=b'\x7fELF\x02\x01': raise ValueError('Expected little-endian ELF64')
        if struct.unpack_from('<HH',data,16)!=(3,183): raise ValueError('Expected ARM64 shared library')
        shoff=struct.unpack_from('<Q',data,40)[0]
        shsize,count=struct.unpack_from('<HH',data,58)
        if shsize!=64 or count==0 or shoff+count*shsize>len(data): raise ValueError('Invalid ELF sections')
        sections=[struct.unpack_from('<IIQQQQIIQQ',data,shoff+i*64) for i in range(count)]
        exported=set()
        for section in sections:
            if section[1]!=11: continue
            offset,size,link,entry_size=section[4],section[5],section[6],section[9]
            if entry_size!=24 or size%24 or offset+size>len(data) or link>=count: raise ValueError('Invalid ELF symbol table')
            strings=sections[link];start,length=strings[4],strings[5]
            if start+length>len(data): raise ValueError('Invalid ELF string table')
            table=data[start:start+length]
            for at in range(offset,offset+size,24):
                name,info,visibility,defined=struct.unpack_from('<IBBH',data,at)
                if defined and info>>4 in (1,2) and info&15==2 and visibility&3 in (0,3):
                    if name>=len(table): raise ValueError('Invalid ELF symbol name')
                    end=table.find(b'\0',name)
                    if end<0: raise ValueError('Unterminated ELF symbol')
                    exported.add(table[name:end].decode('ascii',errors='replace'))
        if not set(EXPORTS)<=exported: raise ValueError('Required native C ABI exports missing')
        return set(EXPORTS)
    except (struct.error,IndexError) as error: raise ValueError('Invalid native ELF') from error

def verify_reports(root):
    root=Path(root); reports=list((root/'app/build/test-results/testDebugUnitTest').glob('TEST-*.xml'))
    if not reports: raise ValueError('Missing JVM test reports')
    count=0
    for path in reports:
        report=ET.parse(path).getroot()
        if any(int(report.get(k,'0')) for k in ('failures','errors','skipped')): raise ValueError('Tests failed or skipped')
        count+=int(report.get('tests','0'))
    if count<1: raise ValueError('No tests executed')
    issues=ET.parse(root/'app/build/reports/lint-results-debug.xml').getroot().findall('issue')
    if any(i.get('severity') in ('Error','Fatal') for i in issues): raise ValueError('Lint failed')
    return {'tests':count,'lint_errors':0,'lint_warnings':sum(i.get('severity')=='Warning' for i in issues)}
