// Direct port of owl24-js/test/masking.test.js - masking.js in this package
// is a verbatim copy of that reference implementation (see this package's
// masking.js header), so its test coverage should be too.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  maskSensitiveData, isSensitiveFieldName, configureMasking,
  luhnValid, ibanValid, routingValid, isPrivateIPv4,
} from '../masking.js';

test('Luhn checksum', () => {
  assert.equal(luhnValid('4111111111111111'), true, 'real Visa test number');
  assert.equal(luhnValid('1234567890123456'), false, 'random non-Luhn digit run');
});

test('PCI-DSS card masking - truncation format, Luhn-gated', () => {
  assert.equal(maskSensitiveData('card: 4111111111111111'), 'card: 411111******1111', 'Visa');
  assert.equal(maskSensitiveData('5500005555555559'), '550000******5559', 'Mastercard');
  assert.equal(maskSensitiveData('378282246310005'), '378282*****0005', 'Amex (15 digits)');
  assert.equal(
    maskSensitiveData('id: 1234567890123456'), 'id: 1234567890123456',
    'a 16-digit run that fails Luhn is left untouched - fixes the old bare-regex over-matching bug'
  );
});

test('secrets - vendor-prefixed formats (gitleaks-derived)', () => {
  assert.equal(maskSensitiveData('key=AKIAIOSFODNN7EXAMPLE'), 'key=[SECRET_MASKED]', 'AWS access key');
  assert.equal(maskSensitiveData('token ghp_' + 'a'.repeat(36)), 'token [SECRET_MASKED]', 'GitHub token');
  assert.equal(maskSensitiveData('xoxb-1234567890-abcdefg'), '[SECRET_MASKED]', 'Slack token');
  assert.equal(maskSensitiveData('sk_live_' + 'a'.repeat(24)), '[SECRET_MASKED]', 'Stripe key');
  assert.equal(
    maskSensitiveData('-----BEGIN RSA PRIVATE KEY-----\nABC123\n-----END RSA PRIVATE KEY-----'),
    '[SECRET_MASKED]', 'PEM private key block'
  );
});

test('tightened JWT Bearer detection', () => {
  const realJwt = 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.abc123XYZ_-';
  assert.equal(maskSensitiveData(realJwt), '[TOKEN_MASKED]', 'a real JWT (including one ending in "-", the boundary bug this replaced) is fully masked');
  assert.equal(
    maskSensitiveData('Authorization: Bearer sometoken123'), 'Authorization: Bearer sometoken123',
    'the old loose regex over-matched this - a non-JWT Bearer token must be left untouched'
  );
});

test('field-name keyword catch-all', () => {
  assert.equal(isSensitiveFieldName('user_password'), true);
  assert.equal(isSensitiveFieldName('stripe_api_key'), true);
  assert.equal(isSensitiveFieldName('service_name'), false);
});

test('IBAN - MOD-97 validated, masks with a regenerated valid checksum', () => {
  const realIban = 'DE89370400440532013000';
  assert.equal(ibanValid(realIban), true);
  assert.equal(ibanValid('DE00000000000000000000'), false, 'IBAN-shaped but invalid checksum');
  const masked = maskSensitiveData(realIban);
  assert.equal(masked.slice(0, 2), 'DE', 'country code preserved');
  assert.equal(ibanValid(masked), true, 'masked IBAN still round-trips as structurally valid');
  assert.equal(maskSensitiveData('ZZ00000000000000000000'), 'ZZ00000000000000000000', 'non-IBAN text left untouched');
});

test('US routing numbers - weighted checksum', () => {
  assert.equal(routingValid('011401533'), true, 'real Bank of America routing number');
  assert.equal(routingValid('123456789'), false, 'random 9 digits');
  assert.equal(maskSensitiveData('routing 011401533'), 'routing [ROUTING_MASKED]');
  assert.equal(maskSensitiveData('id 123456789'), 'id 123456789', 'checksum-failing 9-digit number left untouched');
});

test('IP truncation (pseudonymization, not full redaction)', () => {
  assert.equal(maskSensitiveData('client 203.0.113.42 connected'), 'client 203.0.113.0 connected');
  assert.equal(maskSensitiveData('2001:0db8:85a3:0000:0000:8a2e:0370:7334'), '2001:0db8:85a3:0:0:0:0:0');
});

test('RFC1918 private-range detection (real subnet math)', () => {
  assert.equal(isPrivateIPv4('10.1.2.3'), true);
  assert.equal(isPrivateIPv4('172.20.5.5'), true, 'inside 172.16.0.0/12');
  assert.equal(isPrivateIPv4('172.32.5.5'), false, 'outside 172.16.0.0/12');
  assert.equal(isPrivateIPv4('192.168.1.1'), true);
  assert.equal(isPrivateIPv4('127.0.0.1'), true, 'loopback');
  assert.equal(isPrivateIPv4('8.8.8.8'), false, 'public DNS');
});

test('internal hostname suffix denylist', () => {
  assert.equal(maskSensitiveData('connecting to db-primary.internal now'), 'connecting to [HOSTNAME_MASKED] now');
  assert.equal(maskSensitiveData('redis.default.svc.cluster.local'), '[HOSTNAME_MASKED]');
  assert.equal(maskSensitiveData('example.com'), 'example.com', 'a non-denylisted domain is untouched');
});

test('configureMasking - customer-extensible field names and hostname suffixes', () => {
  configureMasking({ maskFields: ['*internal_customer_id*', 'pricing.*'], internalHostnameSuffixes: ['.mycorp.io'] });
  try {
    assert.equal(isSensitiveFieldName('internal_customer_id'), true);
    assert.equal(isSensitiveFieldName('pricing.tier'), true);
    assert.equal(isSensitiveFieldName('unrelated_field'), false);
    assert.equal(isSensitiveFieldName('password'), true, 'defaults still apply alongside custom patterns');
    assert.equal(maskSensitiveData('worker-3.mycorp.io'), '[HOSTNAME_MASKED]');
    assert.equal(maskSensitiveData('db.internal'), '[HOSTNAME_MASKED]', 'default suffix still applies too');
  } finally {
    configureMasking({}); // reset so this test's config doesn't leak into other test files
  }
  assert.equal(isSensitiveFieldName('internal_customer_id'), false, 'configureMasking({}) clears custom patterns');
});

test('email masking (unchanged from before Task 8)', () => {
  assert.equal(maskSensitiveData('contact me at a@b.com'), 'contact me at [EMAIL_MASKED]');
});
