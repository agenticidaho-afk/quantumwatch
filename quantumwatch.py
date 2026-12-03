"""QuantumWatch: bounded, evidence-based TLS readiness checks."""
import argparse, datetime, json, re, subprocess, sys, ipaddress, os
from pathlib import Path

HYBRID = 'X25519MLKEM768'

def hostname(value):
    value = value.encode('idna').decode('ascii').lower().removesuffix('.')
    if all(re.fullmatch(r'(?:[0-9]+|0x[0-9a-f]+)', x) for x in value.split('.')):
        raise ValueError('Numeric address forms are not supported.')
    if len(value)>253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in value.split('.')) or '.' not in value:
        raise ValueError('Provide a DNS hostname, not a URL, IP address or port.')
    try: ipaddress.ip_address(value)
    except ValueError: return value
    raise ValueError('IP addresses are not supported.')

def run(args, timeout=12):
    try:
        p=subprocess.run(['openssl', *args], input='', stdout=subprocess.DEVNULL if args[0]=='s_client' else subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout, errors='replace', env={**os.environ, 'LC_ALL':'C'})
        return p.returncode, p.stderr if args[0]=='s_client' else p.stdout+'\n'+p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, str(e)

def parse_probe(code, output, group):
    def fields(pattern):
        return [x.strip() for x in re.findall(pattern, output, re.M|re.I)]
    protocols=fields(r'^[ \t]*(?:Protocol version:|Protocol[ \t]*:)[ \t]*([^\r\n]+)')
    groups=fields(r'^[ \t]*(?:Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key):[ \t]*([^\r\n]+)')
    verification=fields(r'^[ \t]*Verification:[ \t]*([^\r\n]+)')
    signatures=fields(r'^[ \t]*Signature type:[ \t]*([^\r\n]+)')
    actual=groups[0] if len(groups)==1 else None
    verified=verification==['OK'] and not re.search(r'(?im)verify error|verification error|certificate verify failed',output)
    success=code==0 and protocols==['TLSv1.3'] and verified and actual is not None and actual.split(',')[0].strip().lower()==group.lower() and len(signatures)<=1
    return {'handshake_signature_type':signatures[0] if success and signatures else None,'offered_group':group,'negotiated_group':actual if success else None,'status':'demonstrated' if success else 'inconclusive','certificate_verified':True if success else None,'exit_code':code,'evidence':output.strip()[:6000]}

def assess(host):
    host=hostname(host)
    code,version=run(['version'])
    if code!=0 or not re.search(r'OpenSSL\s+(?:3\.(?:[5-9]|\d{2,})|[4-9]\d*\.)',version):
        raise RuntimeError('OpenSSL 3.5+ required: '+version.strip())
    code,groups=run(['list','-tls1_3','-tls-groups'])
    if code!=0 or HYBRID not in re.split(r'[:\s]+',groups):
        raise RuntimeError('Local OpenSSL hybrid group unavailable; no remote finding made.')
    probes=[]
    for group in ('X25519',HYBRID):
        code,output=run(['s_client','-connect',host+':443','-servername',host,'-verify_hostname',host,'-verify_return_error','-tls1_3','-groups',group,'-brief'])
        probes.append(parse_probe(code,output,group))
    return {'schema_version':1,'target':host,'timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'openssl':version.strip(),'scope':'Public TLS endpoint, TCP 443, two single-group handshakes; not a compliance audit.', 'probes':probes,'finding':'hybrid_key_establishment_demonstrated' if probes[1]['status']=='demonstrated' else 'hybrid_key_establishment_not_demonstrated','limitations':['A failed probe does not establish lack of server support.','Certificate signature algorithm, origin TLS, application cryptography and stored data are not assessed.','Results apply only to the endpoint and time tested.'],'next_steps':['Inventory cryptographic dependencies and certificate signature algorithms.','Verify authorized origin connections separately.','Repeat inconclusive tests from a known-good network.']}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('host');p.add_argument('--authorized',action='store_true',help='Confirm authorization to test this endpoint');p.add_argument('--output',type=Path);a=p.parse_args()
    if not a.authorized:p.error('Confirm permission with --authorized.')
    try: report=assess(a.host)
    except (ValueError,RuntimeError) as e:p.exit(2,str(e)+'\n')
    data=json.dumps(report,indent=2)+'\n'
    try:
        if a.output:
            with a.output.open('x',encoding='utf-8') as f: f.write(data)
        else:print(data,end='')
    except OSError as e:p.exit(2,'Cannot write report: '+str(e)+'\n')
    return 0 if report['finding']=='hybrid_key_establishment_demonstrated' else 1
if __name__=='__main__':sys.exit(main())
