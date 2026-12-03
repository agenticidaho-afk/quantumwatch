"""Inspect server-sent certificates separately from TLS handshake evidence."""
import re, tempfile
from pathlib import Path
from quantumwatch import bounded_process, hostname
PEM = re.compile(r'-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----')
def inspect_pem(pem):
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/'certificate.pem'
        path.write_text(pem,encoding='ascii')
        code,out=bounded_process(['openssl','x509','-in',str(path),'-noout','-subject','-issuer','-dates','-fingerprint','-sha256','-text'])
    if code!=0:
        return None
    def field(pattern):
        m=re.search(pattern,out,re.M)
        return m.group(1).strip() if m else None
    signatures=re.findall(r'^\s*Signature Algorithm:\s*([^\r\n]+)',out,re.M)
    signature=signatures[0].strip() if signatures and len(set(x.strip() for x in signatures))==1 else None
    if not signature:return None
    return {'subject':field(r'^subject=(.+)$'),'issuer':field(r'^issuer=(.+)$'),'not_before':field(r'^notBefore=(.+)$'),'not_after':field(r'^notAfter=(.+)$'),'sha256_fingerprint':field(r'^sha256 Fingerprint=(.+)$') or field(r'^SHA256 Fingerprint=(.+)$'),'signature_algorithm':signature,'public_key_algorithm':field(r'^\s*Public Key Algorithm:\s*([^\r\n]+)')}
def inventory(code,output):
    if code!=0 or not re.search(r'^Verify return code: 0 \(ok\)\s*$',output,re.M) or re.search(r'verify error|certificate verify failed',output,re.I):
        return {'status':'inconclusive','certificates':[],'reason':'Authenticated certificate collection not demonstrated'}
    pems=PEM.findall(output)
    if not pems or len(pems)>12:return {'status':'inconclusive','certificates':[],'reason':'Missing or excessive server-sent certificates'}
    certs=[inspect_pem(p) for p in pems]
    if any(c is None for c in certs):return {'status':'inconclusive','certificates':[],'reason':'Certificate decoding incomplete'}
    return {'status':'observed','certificates':certs,'scope':'Server-sent certificates only; not a reconstructed validated chain or proof of quantum-resistant authentication. Separate connection from key exchange tests.'}
def assess_certificates(host):
    host=hostname(host)
    code,out=bounded_process(['openssl','s_client','-connect',host+':443','-servername',host,'-verify_hostname',host,'-verify_return_error','-tls1_3','-showcerts','-no_ign_eof'])
    return inventory(code,out)
