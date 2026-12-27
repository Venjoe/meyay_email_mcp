import crypto from 'node:crypto';

/** An unencrypted private key and its certificate, both as PEM text. */
export interface CertificatePair {
  privateKey: string;
  certificate: string;
}

/** One DER element: tag, length, content. */
function der(tag: number, ...content: Buffer[]): Buffer {
  const body = Buffer.concat(content);
  if (body.length < 0x80) return Buffer.concat([Buffer.from([tag, body.length]), body]);
  const hex = body.length.toString(16);
  const length = Buffer.from(hex.length % 2 ? `0${hex}` : hex, 'hex');
  return Buffer.concat([Buffer.from([tag, 0x80 | length.length]), length, body]);
}

const SEQUENCE = 0x30;
const OCTETS = 0x04;
const TRUE = Buffer.from('0101ff', 'hex');
const oid = (hex: string) => der(0x06, Buffer.from(hex, 'hex'));
const SHA256_WITH_RSA = der(SEQUENCE, oid('2a864886f70d01010b'), Buffer.from('0500', 'hex'));

/** Two-digit years mean 1950 to 2049, so later ones need the long form. */
function time(date: Date): Buffer {
  const digits = date.toISOString().replace(/\.\d+Z$/, 'Z').replace(/[-:T]/g, '');
  return date.getUTCFullYear() < 2050 ? der(0x17, Buffer.from(digits.slice(2))) : der(0x18, Buffer.from(digits));
}

/** A key with a self-signed certificate, which Node.js cannot issue and for which openssl would have to be installed. */
export function createCertificate(commonName: string, days: number): CertificatePair {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const keyId = crypto.createHash('sha1').update(publicKey.export({ type: 'pkcs1', format: 'der' })).digest();
  const serial = crypto.randomBytes(16);
  serial[0] = (serial[0]! & 0x7f) | 0x40; // positive, and without a leading zero
  const name = der(SEQUENCE, der(0x31, der(SEQUENCE, oid('550403'), der(0x0c, Buffer.from(commonName)))));
  const now = Date.now();
  const extensions = der(
    SEQUENCE,
    der(SEQUENCE, oid('551d13'), TRUE, der(OCTETS, der(SEQUENCE))), // basicConstraints: not an authority
    der(SEQUENCE, oid('551d0f'), TRUE, der(OCTETS, Buffer.from('03020780', 'hex'))), // keyUsage: digitalSignature
    der(SEQUENCE, oid('551d0e'), der(OCTETS, der(OCTETS, keyId))) // subjectKeyIdentifier
  );
  const body = der(
    SEQUENCE,
    der(0xa0, Buffer.from('020102', 'hex')), // version 3
    der(0x02, serial),
    SHA256_WITH_RSA,
    name,
    der(SEQUENCE, time(new Date(now - 5 * 60_000)), time(new Date(now + days * 86_400_000))),
    name,
    spki,
    der(0xa3, extensions)
  );
  const signature = crypto.sign('sha256', body, privateKey);
  const certificate = new crypto.X509Certificate(der(SEQUENCE, body, SHA256_WITH_RSA, der(0x03, Buffer.from([0]), signature)));
  return { privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(), certificate: certificate.toString() };
}

/** Finds the key and the certificate in PEM text. Refuses a pair that does not match, which could never sign in. */
export function readCertificatePair(pem: string): CertificatePair {
  const blocks = pem.match(/-----BEGIN ([A-Z0-9 ]+)-----[\s\S]+?-----END \1-----/g) ?? [];
  const keys = blocks.filter((block) => block.includes('PRIVATE KEY-----'));
  const certificates = blocks.filter((block) => block.startsWith('-----BEGIN CERTIFICATE-----'));
  if (keys.length !== 1 || certificates.length === 0) {
    throw new Error('Expected one private key and its certificate, both in PEM format.');
  }
  if (/ENCRYPTED/.test(keys[0]!)) throw new Error('The private key has a password. Remove it first, for example with openssl pkey.');
  const key = crypto.createPrivateKey(keys[0]!);
  if (key.asymmetricKeyType !== 'rsa') throw new Error('Microsoft 365 accounts need an RSA key.');
  // Exports often contain the certificates of the issuers too
  const certificate = certificates.map((block) => new crypto.X509Certificate(block)).find((cert) => cert.checkPrivateKey(key));
  if (!certificate) throw new Error('The private key and the certificate do not match.');
  return { privateKey: key.export({ type: 'pkcs8', format: 'pem' }).toString(), certificate: certificate.toString() };
}

/** The SHA-1 thumbprint, by which Entra knows a certificate. */
export function thumbprint(certificate: string): string {
  return new crypto.X509Certificate(certificate).fingerprint.replaceAll(':', '');
}
