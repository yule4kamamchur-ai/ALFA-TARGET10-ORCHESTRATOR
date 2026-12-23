// Local format diagnosis only. No token signing, API, filesystem, subprocess,
// key output, fingerprint, length, or transformation of the stored secret.
import {createPrivateKey, webcrypto} from 'node:crypto';
import {pathToFileURL} from 'node:url';
const MAX=65536;
const accepted=new Set(['VALID_RSA_PEM_PKCS1','VALID_RSA_PEM_PKCS8','VALID_RSA_PEM_CRLF',
  'VALID_RSA_PEM_ESCAPED_LF','VALID_AFTER_ESCAPED_CRLF','BASE64_OF_VALID_PEM',
  'MISSING','INVALID_FORMAT_OR_TRUNCATED','UNSUPPORTED_KEY_TYPE']);
const invalid='INVALID_FORMAT_OR_TRUNCATED';
const unsupported='UNSUPPORTED_KEY_TYPE';
const rsa1='-----BEGIN RSA PRIVATE KEY-----';
const pkcs8='-----BEGIN PRIVATE KEY-----';

// Matches universal-github-app-jwt 2.2.0 native Node normalization:
// trim by Actions core, replace escaped LF, convert PKCS1 -> PKCS8,
// remove PEM boundary lines, WebCrypto import. No JWT is ever made.
export async function parseKey(value) {
  const m=value.trim().match(/^-----BEGIN ([A-Z0-9 ]+)-----\r?\n([\s\S]+)\r?\n-----END \1-----$/);
  if (!m) return invalid;
  if (!['RSA PRIVATE KEY','PRIVATE KEY'].includes(m[1])) return unsupported;
  if (!/^[A-Za-z0-9+/=\r\n]+$/.test(m[2])) return invalid;
  try {
    const key=createPrivateKey(value.trim());
    if (key.asymmetricKeyType!=='rsa') return unsupported;
    const converted=value.includes(rsa1)?key.export({type:'pkcs8',format:'pem'}):value;
    const payload=converted.trim().split('\n').slice(1,-1).join('');
    const der=Uint8Array.from(atob(payload),c=>c.charCodeAt(0));
    await webcrypto.subtle.importKey('pkcs8',der,{name:'RSASSA-PKCS1-v1_5',hash:{name:'SHA-256'}},false,['sign']);
    return m[1]==='RSA PRIVATE KEY'?'VALID_RSA_PEM_PKCS1':'VALID_RSA_PEM_PKCS8';
  } catch {return invalid;}
}

export async function classify(value) {
  if (typeof value!=='string'||!value.trim()) return 'MISSING';
  if (value.length>MAX) return invalid;
  const clean=value.trim();
  const normalized=clean.replace(/\\n/g,'\n');
  const direct=await parseKey(normalized);
  if (direct.startsWith('VALID_RSA_PEM')) {
    if (clean.includes('\\n')) return 'VALID_RSA_PEM_ESCAPED_LF';
    if (clean.includes('\r\n')) return 'VALID_RSA_PEM_CRLF';
    return direct;
  }
  if (direct===unsupported) return unsupported;
  if (clean.includes('\\r\\n')) {
    const repaired=await parseKey(clean.replace(/\\r\\n/g,'\n').replace(/\\n/g,'\n'));
    if (repaired.startsWith('VALID_RSA_PEM')) return 'VALID_AFTER_ESCAPED_CRLF';
  }
  // Diagnose a whole-PEM wrapper, not unconstrained guessing or conversion.
  // Strict canonical RFC4648 text only. No decoded bytes are output or reused.
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(clean)&&clean.length%4===0) {
    try {
      const raw=Buffer.from(clean,'base64');
      if (raw.toString('base64')===clean&&raw.length<=MAX) {
        const result=await parseKey(raw.toString('utf8').trim().replace(/\\n/g,'\n'));
        if (result.startsWith('VALID_RSA_PEM')) return 'BASE64_OF_VALID_PEM';
        if (result===unsupported) return unsupported;
      }
    } catch {}
  }
  return invalid;
}
async function main() {
  try {
    const result=await classify(process.env.TARGET10_DIAGNOSTIC_KEY);
    if (!accepted.has(result)) throw Error();
    console.log('KEY_DIAGNOSTIC_'+result);
  } catch {
    console.log('HOLD_KEY_DIAGNOSTIC');process.exitCode=3;
  }
}
if (process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href) await main();
