// Face ID / Touch ID / Windows Hello unlock using a passkey with the WebAuthn PRF extension.
// The PRF extension returns a secret that the authenticator only releases after a biometric
// check; we turn that secret into a key that unlocks the vault. Supported in Safari 18+ (iOS/macOS,
// iCloud Keychain passkeys) and Chrome 116+ (Google Password Manager / platform authenticators).
import { b64, randomBytes } from './crypto.js';

export function biometricAvailable() {
  return !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext);
}

export async function platformAuthenticatorAvailable() {
  if (!biometricAvailable()) return false;
  try {
    return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  } catch {
    return false;
  }
}

async function evaluatePrf(credentialIdBytes, prfSalt) {
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: randomBytes(32),
      allowCredentials: [{ type: 'public-key', id: credentialIdBytes }],
      userVerification: 'required',
      timeout: 60_000,
      extensions: { prf: { eval: { first: prfSalt } } },
    },
  });
  const out = assertion?.getClientExtensionResults()?.prf?.results?.first;
  if (!out) throw new Error('PRF_UNSUPPORTED');
  return new Uint8Array(out);
}

/** Create the unlock passkey and return { credentialId, prfSalt, prfOutput }. */
export async function enrollBiometric() {
  const prfSalt = randomBytes(32);
  const cred = await navigator.credentials.create({
    publicKey: {
      challenge: randomBytes(32),
      rp: { name: 'PocketVault' },
      user: { id: randomBytes(16), name: 'PocketVault unlock', displayName: 'PocketVault unlock' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: {
        authenticatorAttachment: 'platform',
        residentKey: 'required',
        userVerification: 'required',
      },
      timeout: 60_000,
      extensions: { prf: { eval: { first: prfSalt } } },
    },
  });
  const ext = cred.getClientExtensionResults()?.prf;
  if (ext && ext.enabled === false) throw new Error('PRF_UNSUPPORTED');
  const idBytes = new Uint8Array(cred.rawId);
  // Some platforms return the PRF result on create; others only on get.
  let out = ext?.results?.first ? new Uint8Array(ext.results.first) : null;
  if (!out) out = await evaluatePrf(idBytes, prfSalt);
  return { credentialId: b64.encode(idBytes), prfSalt: b64.encode(prfSalt), prfOutput: out };
}

/** Prompt Face ID / Touch ID and return the PRF output for the stored passkey. */
export function biometricPrf(bio) {
  return evaluatePrf(b64.decode(bio.credentialId), b64.decode(bio.prfSalt));
}
