import { X509Certificate } from 'node:crypto';
import fs from 'node:fs';
import tls from 'node:tls';
import type { ImapAccountConfig, MailSecurity } from '../types.js';

export const imapSecurity = (account: ImapAccountConfig): MailSecurity =>
  account.imapSecurity ?? (account.imapPort === 143 ? 'starttls' : 'tls');

export const smtpSecurity = (account: ImapAccountConfig): MailSecurity =>
  account.smtpSecurity ?? (account.smtpPort === 465 ? 'tls' : 'starttls');

const certificatesOf = (pem: string) => pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [];

/** What Node.js trusts by itself. Before 22.15 it does not tell. */
function usualAuthorities(): string[] {
  if (tls.getCACertificates) return tls.getCACertificates('default');
  const extra = process.env.NODE_EXTRA_CA_CERTS;
  try {
    return [...tls.rootCertificates, ...(extra ? certificatesOf(fs.readFileSync(extra, 'utf8')) : [])];
  } catch {
    // Node.js ignores a file that it cannot read, too
    return [...tls.rootCertificates];
  }
}

/**
 * TLS options that also trust the certificates of the account, which can be an authority or the server's own.
 * A server that shows one of exactly these may have any name: Proton Bridge, for example, has only 127.0.0.1 in
 * its certificate, whatever address a container reaches it at.
 */
export function tlsOptions(account: ImapAccountConfig): tls.ConnectionOptions | undefined {
  if (!account.tlsCertificate) return undefined;
  const own = certificatesOf(account.tlsCertificate);
  const fingerprints = own.map((pem) => new X509Certificate(pem).fingerprint256);
  return {
    // Setting `ca` replaces the usual authorities, including those of NODE_EXTRA_CA_CERTS
    ca: [...usualAuthorities(), ...own],
    allowPartialTrustChain: true,
    checkServerIdentity: (host, certificate) =>
      fingerprints.includes(certificate.fingerprint256) ? undefined : tls.checkServerIdentity(host, certificate),
  };
}
