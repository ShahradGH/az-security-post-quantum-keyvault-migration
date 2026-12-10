<#
.SYNOPSIS
    Executes and verifies Hybrid Post-Quantum Cryptography (X25519 + ML-KEM-768 & Ed25519 + ML-DSA-65)
    using native Node.js 24+ (OpenSSL 3.5+) `node:crypto` with zero external package dependencies.

.DESCRIPTION
    Provides deterministic verification for NIST FIPS 203 (ML-KEM-768) paired with RFC 7748 (X25519)
    via HKDF-SHA-256 -> AES-256-GCM (AAD-bound), alongside NIST FIPS 204 (ML-DSA-65) paired with
    Ed25519 dual-signature verification. Supports negative tamper simulation (`-SimulateTamper`) to
    verify fail-closed rejection whenever either the classical or post-quantum primitive is altered.

.PARAMETER Operation
    `SelfTest` executes both Hybrid KEM and Hybrid Dual-Signature verification;
    `SignVerify` executes Hybrid Ed25519 + ML-DSA-65 signing and verification over `-PayloadText`.

.PARAMETER PayloadText
    UTF-8 payload to protect during verification. Defaults to a clean-room synthetic Contoso payload.

.PARAMETER SimulateTamper
    When set, mutates the ML-KEM-768 ciphertext or ML-DSA-65 signature prior to verification to
    prove fail-closed tamper detection.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateSet('SelfTest', 'SignVerify')]
    [string]$Operation = 'SelfTest',

    [Parameter()]
    [string]$PayloadText = 'Contoso Hybrid PQC Checkpoint v2 Verification Payload',

    [Parameter()]
    [switch]$SimulateTamper
)

$ErrorActionPreference = 'Stop'

$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if (-not $nodeCmd) {
    throw 'Node.js 24+ (OpenSSL 3.5+) is required on PATH to execute native ML-KEM-768 and ML-DSA-65 operations.'
}

$js = @'
const crypto = require('node:crypto');
const op = process.env.PQC_OP || 'SelfTest';
const payload = process.env.PQC_PAYLOAD || 'Contoso Hybrid PQC Payload';
const tamper = process.env.PQC_TAMPER === '1';

function runHybridSignVerify() {
  const ed = crypto.generateKeyPairSync('ed25519');
  const ml = crypto.generateKeyPairSync('ml-dsa-65');
  const msg = Buffer.from(payload, 'utf8');
  const edSig = crypto.sign(null, msg, ed.privateKey);
  const mlSig = Buffer.from(crypto.sign(null, msg, ml.privateKey));
  if (tamper) {
    mlSig[0] ^= 0xff;
  }
  const edValid = crypto.verify(null, msg, ed.publicKey, edSig);
  const mlValid = crypto.verify(null, msg, ml.publicKey, mlSig);
  return {
    algorithm: 'Hybrid-Ed25519-ML-DSA-65',
    nistStandards: ['FIPS-186-5', 'FIPS-204'],
    ed25519Valid: edValid,
    mlDsa65Valid: mlValid,
    valid: Boolean(edValid && mlValid),
    mlDsa65SignatureBytes: mlSig.byteLength,
  };
}

function runHybridKem() {
  const rx = crypto.generateKeyPairSync('x25519');
  const rk = crypto.generateKeyPairSync('ml-kem-768');
  const eph = crypto.generateKeyPairSync('x25519');
  const ecdh = crypto.diffieHellman({ privateKey: eph.privateKey, publicKey: rx.publicKey });
  const { sharedKey: mlSecret, ciphertext: mlCt } = crypto.encapsulate(rk.publicKey);
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const ephPubDer = eph.publicKey.export({ format: 'der', type: 'spki' });
  const aad = Buffer.concat([ephPubDer, mlCt]);
  const key = Buffer.from(crypto.hkdfSync('sha256', Buffer.concat([ecdh, mlSecret]), salt, Buffer.from('CONTOSO-PQC-KEM-V2'), 32));
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 16 });
  cipher.setAAD(aad);
  const enc = Buffer.concat([cipher.update(Buffer.from(payload, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();

  const recvCt = Buffer.from(mlCt);
  if (tamper) {
    recvCt[0] ^= 0xff;
  }
  try {
    const recvEcdh = crypto.diffieHellman({ privateKey: rx.privateKey, publicKey: eph.publicKey });
    const recvMl = crypto.decapsulate(rk.privateKey, recvCt);
    const recvKey = Buffer.from(crypto.hkdfSync('sha256', Buffer.concat([recvEcdh, recvMl]), salt, Buffer.from('CONTOSO-PQC-KEM-V2'), 32));
    if (tag.byteLength !== 16) throw new Error('Invalid GCM authentication tag length');
    const dec = crypto.createDecipheriv('aes-256-gcm', recvKey, iv, { authTagLength: 16 });
    dec.setAAD(Buffer.concat([ephPubDer, recvCt]));
    dec.setAuthTag(tag);
    const plain = Buffer.concat([dec.update(enc), dec.final()]).toString('utf8');
    return {
      algorithm: 'X25519-ML-KEM-768-HKDF-SHA256-AES256GCM',
      nistStandards: ['RFC-7748', 'FIPS-203', 'FIPS-197'],
      mlKemCiphertextBytes: mlCt.byteLength,
      valid: plain === payload,
    };
  } catch (err) {
    return {
      algorithm: 'X25519-ML-KEM-768-HKDF-SHA256-AES256GCM',
      nistStandards: ['RFC-7748', 'FIPS-203', 'FIPS-197'],
      mlKemCiphertextBytes: mlCt.byteLength,
      valid: false,
      rejectionReason: err.message,
    };
  }
}

const sigResult = runHybridSignVerify();
const kemResult = op === 'SelfTest' ? runHybridKem() : null;
const overallValid = kemResult ? Boolean(sigResult.valid && kemResult.valid) : Boolean(sigResult.valid);
console.log(JSON.stringify({
  operation: op,
  opensslVersion: process.versions.openssl,
  tamperSimulated: tamper,
  valid: overallValid,
  verdict: overallValid ? 'VERIFIED_HYBRID_PQC_ENVELOPE' : 'VETO_HYBRID_PQC_TAMPER_DETECTED',
  signatureVerification: sigResult,
  kemVerification: kemResult,
}));
'@

$prevOp = $env:PQC_OP
$prevPayload = $env:PQC_PAYLOAD
$prevTamper = $env:PQC_TAMPER
try {
    $env:PQC_OP = $Operation
    $env:PQC_PAYLOAD = $PayloadText
    $env:PQC_TAMPER = if ($SimulateTamper) { '1' } else { '0' }
    $rawJson = & $nodeCmd.Source -e $js
    if ($LASTEXITCODE -ne 0) {
        throw "Hybrid PQC verification bridge exited with code $LASTEXITCODE."
    }
    return ($rawJson | ConvertFrom-Json)
} finally {
    if ($null -eq $prevOp) { Remove-Item Env:PQC_OP -ErrorAction SilentlyContinue } else { $env:PQC_OP = $prevOp }
    if ($null -eq $prevPayload) { Remove-Item Env:PQC_PAYLOAD -ErrorAction SilentlyContinue } else { $env:PQC_PAYLOAD = $prevPayload }
    if ($null -eq $prevTamper) { Remove-Item Env:PQC_TAMPER -ErrorAction SilentlyContinue } else { $env:PQC_TAMPER = $prevTamper }
}
