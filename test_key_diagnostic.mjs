import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {classify} from './key_diagnostic.mjs';
const {privateKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const pkcs1=privateKey.export({type:'pkcs1',format:'pem'});
const pkcs8=privateKey.export({type:'pkcs8',format:'pem'});
const ec=generateKeyPairSync('ec',{namedCurve:'prime256v1'}).privateKey.export({type:'pkcs8',format:'pem'});
const cases=[
 [undefined,'MISSING'],['  ','MISSING'],
 [pkcs1,'VALID_RSA_PEM_PKCS1'],[pkcs8,'VALID_RSA_PEM_PKCS8'],
 [pkcs1.replace(/\n/g,'\r\n'),'VALID_RSA_PEM_CRLF'],
 [pkcs8.replace(/\n/g,'\\n'),'VALID_RSA_PEM_ESCAPED_LF'],
 [pkcs1.replace(/\n/g,'\\r\\n'),'VALID_AFTER_ESCAPED_CRLF'],
 [Buffer.from(pkcs1).toString('base64'),'BASE64_OF_VALID_PEM'],
 ['private-key.pem','INVALID_FORMAT_OR_TRUNCATED'],
 [pkcs1.slice(0,-60),'INVALID_FORMAT_OR_TRUNCATED'],
 [ec,'UNSUPPORTED_KEY_TYPE'],
 ['-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----','UNSUPPORTED_KEY_TYPE'],
 ['x'.repeat(65537),'INVALID_FORMAT_OR_TRUNCATED']
];
for(const [v,want] of cases)assert.equal(await classify(v),want);
console.log('13 synthetic classifications PASS');
