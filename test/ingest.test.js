import { test } from 'node:test';
import assert from 'node:assert/strict';
import { assetMatchesCpe, assetMatchesName, compareVersions, matchesKeywords, versionInRange } from '../src/ingest/matcher.js';
import { displayVendor, parseNvdVulnerability, vendorFromCna } from '../src/ingest/nvd.js';

test('noms d\'éditeurs homogènes entre CPE, CNA et KEV', () => {
  assert.equal(displayVendor('paloaltonetworks'), 'Palo Alto Networks');
  assert.equal(displayVendor('fortinet'), 'Fortinet');
  assert.equal(displayVendor('php'), 'PHP');
  assert.equal(displayVendor('red_hat'), 'Red Hat');
  assert.equal(displayVendor('OpenJS Foundation'), 'OpenJS Foundation');
  assert.equal(displayVendor(undefined), undefined);
});

test('éditeur déduit du CNA pour les CVE sans CPE', () => {
  assert.equal(vendorFromCna('psirt@fortinet.com'), 'Fortinet');
  assert.equal(vendorFromCna('psirt@paloaltonetworks.com'), 'Palo Alto Networks');
  assert.equal(vendorFromCna('secure@citrix.com'), 'Citrix');
  assert.equal(vendorFromCna('cve@mitre.org'), undefined);
  assert.equal(vendorFromCna('security-advisories@github.com'), undefined);
  assert.equal(vendorFromCna(undefined), undefined);
});

test('comparaison de versions tolérante', () => {
  assert.equal(compareVersions('7.2.10', '7.2.9'), 1);
  assert.equal(compareVersions('7.2.6', '7.2.6'), 0);
  assert.equal(compareVersions('22.7R2.4', '22.7R2.5'), -1);
  assert.equal(compareVersions('9.6p1', '9.8p1'), -1);
  assert.equal(compareVersions('14.1-47.46', '14.1-47.48'), -1);
  assert.equal(compareVersions('1.0', '1.0.1'), -1);
  assert.equal(compareVersions('2.15.0', '2.15.0-rc1'), 1);
});

test('plages de versions NVD', () => {
  const m = { versionStartIncluding: '7.2.0', versionEndExcluding: '7.2.11' };
  assert.equal(versionInRange('7.2.10', m), true);
  assert.equal(versionInRange('7.2.11', m), false);
  assert.equal(versionInRange('7.0.15', m), false);
  assert.equal(versionInRange('7.2.0', { versionStartExcluding: '7.2.0' }), false);
  assert.equal(versionInRange('', m), false);
});

test('rapprochement CPE avec l\'inventaire', () => {
  const asset = { cpe: 'cpe:2.3:o:fortinet:fortios:7.2.10:*:*:*:*:*:*:*', version: '7.2.10' };
  const vuln = [{ vulnerable: true, criteria: 'cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*', versionStartIncluding: '7.2.0', versionEndExcluding: '7.2.11' }];
  const fixed = [{ vulnerable: true, criteria: 'cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*', versionStartIncluding: '7.2.0', versionEndExcluding: '7.2.10' }];
  const other = [{ vulnerable: true, criteria: 'cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*' }];
  const exact = [{ vulnerable: true, criteria: 'cpe:2.3:o:fortinet:fortios:7.2.10:*:*:*:*:*:*:*' }];
  const notVulnerable = [{ vulnerable: false, criteria: 'cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*' }];
  assert.equal(assetMatchesCpe(asset, vuln), true);
  assert.equal(assetMatchesCpe(asset, fixed), false);
  assert.equal(assetMatchesCpe(asset, other), false);
  assert.equal(assetMatchesCpe(asset, exact), true);
  assert.equal(assetMatchesCpe(asset, notVulnerable), false);
  assert.equal(assetMatchesCpe({ cpe: null }, vuln), false);
  // Version « - » (non applicable) : ne vaut pas « toutes versions »
  const na = [{ vulnerable: true, criteria: 'cpe:2.3:o:fortinet:fortios:-:*:*:*:*:*:*:*' }];
  assert.equal(assetMatchesCpe(asset, na), false);
  // Version exacte avec mise à jour (pan-os:11.1.6:h1) : rapprochée sur la version
  const pan = { cpe: 'cpe:2.3:o:paloaltonetworks:pan-os:11.1.6:*:*:*:*:*:*:*', version: '11.1.6' };
  assert.equal(assetMatchesCpe(pan, [{ vulnerable: true, criteria: 'cpe:2.3:o:paloaltonetworks:pan-os:11.1.6:h1:*:*:*:*:*:*' }]), true);
});

test('rapprochement par nom (catalogue KEV)', () => {
  const asset = { vendor: 'Ivanti', product: 'Connect Secure' };
  assert.equal(assetMatchesName(asset, 'Ivanti', 'Connect Secure'), true);
  assert.equal(assetMatchesName(asset, 'Ivanti', 'Connect Secure, Policy Secure, and ZTA Gateways'), true);
  assert.equal(assetMatchesName(asset, 'Ivanti', 'Endpoint Manager'), false);
  assert.equal(assetMatchesName(asset, 'Fortinet', 'Connect Secure'), false);
});

test('mots-clés surveillés', () => {
  assert.equal(matchesKeywords('Fortinet FortiOS SSL-VPN heap overflow', ['PAN-OS', 'fortios']), 'fortios');
  assert.equal(matchesKeywords('Apache Tomcat', ['FortiOS']), null);
});

test('conversion d\'un enregistrement NVD 2.0', () => {
  const v = {
    cve: {
      id: 'CVE-2099-0001', published: '2099-01-02T10:00:00.000', lastModified: '2099-01-03T10:00:00.000', vulnStatus: 'Analyzed',
      descriptions: [{ lang: 'es', value: 'x' }, { lang: 'en', value: 'A heap overflow in Example Gateway allows RCE. More text.' }],
      metrics: {
        cvssMetricV31: [{ source: 'nvd@nist.gov', type: 'Primary', cvssData: { baseScore: 9.8, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } }],
      },
      weaknesses: [{ description: [{ lang: 'en', value: 'CWE-122' }] }],
      configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:example:gateway:*:*:*:*:*:*:*:*', versionEndExcluding: '3.4.1' }] }] }],
      references: [{ url: 'https://example.org/advisory', source: 'example', tags: ['Vendor Advisory'] }],
      cisaExploitAdd: '2099-01-04', cisaActionDue: '2099-01-25', cisaRequiredAction: 'Apply updates.', cisaVulnerabilityName: 'Example Gateway Heap Overflow',
    },
  };
  const { record, cpeMatches, rejected } = parseNvdVulnerability(v);
  assert.equal(record.id, 'CVE-2099-0001');
  assert.equal(record.title, 'Example Gateway Heap Overflow');
  assert.equal(record.vendor, 'Example');
  assert.equal(record.cvss31_score, 9.8);
  assert.equal(record.cwe, 'CWE-122');
  assert.equal(record.kev, true);
  assert.equal(record.affected[0].versions, '< 3.4.1');
  assert.equal(record.affected[0].fixed, '3.4.1');
  assert.equal(record.refs[0].label, 'Vendor Advisory');
  assert.equal(cpeMatches.length, 1);
  assert.equal(rejected, false);
});
