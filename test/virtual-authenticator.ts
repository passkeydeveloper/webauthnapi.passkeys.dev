import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';
import { isoBase64URL, isoCBOR, isoUint8Array } from '@simplewebauthn/server/helpers';

const encoder = new TextEncoder();

function concat(...parts: Uint8Array<ArrayBuffer>[]): Uint8Array<ArrayBuffer> {
  return isoUint8Array.concat(parts);
}

/** WebCrypto emits raw r||s signatures but WebAuthn wants ASN.1 DER */
function rawToDer(raw: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  const encodeInt = (bytes: Uint8Array<ArrayBuffer>) => {
    let i = 0;
    while (i < bytes.length - 1 && bytes[i] === 0) i++;
    let int = bytes.slice(i);
    if (int[0] & 0x80) int = concat(new Uint8Array([0]), int);
    return concat(new Uint8Array([0x02, int.length]), int);
  };
  const body = concat(encodeInt(raw.slice(0, 32)), encodeInt(raw.slice(32)));
  return concat(new Uint8Array([0x30, body.length]), body);
}

async function sha256(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', data as BufferSource));
}

/** COSE algorithm IDs for the ML-DSA parameter sets (AKP keys) */
const ML_DSA_COSE_ALGS = { 'ML-DSA-44': -48, 'ML-DSA-65': -49, 'ML-DSA-87': -50 } as const;
export type VirtualAuthenticatorAlg = 'ES256' | keyof typeof ML_DSA_COSE_ALGS;

/** A software ES256 or ML-DSA authenticator that produces the JSON a browser would send back */
export class VirtualAuthenticator {
  readonly credentialId = crypto.getRandomValues(new Uint8Array(32));
  counter = 0;
  #keyPair!: CryptoKeyPair;

  constructor(
    private rpId = 'example.com',
    private origin = 'https://example.com',
    private alg: VirtualAuthenticatorAlg = 'ES256',
  ) {}

  async register(
    options: { challenge: string },
    { uv = false, rk = true, synced = false } = {},
  ): Promise<RegistrationResponseJSON> {
    const cosePublicKey = this.alg === 'ES256' ? await this.#generateES256() : await this.#generateMLDSA(this.alg);

    const credIdLength = new Uint8Array([0, this.credentialId.length]);
    const authData = concat(
      await sha256(encoder.encode(this.rpId)),
      new Uint8Array([0x41 | (uv ? 0x04 : 0) | (synced ? 0x18 : 0)]),
      new Uint8Array(4),
      new Uint8Array(16),
      credIdLength,
      this.credentialId,
      cosePublicKey,
    );

    const attestationObject = isoCBOR.encode(
      new Map<string, string | Uint8Array | Map<string, never>>([
        ['fmt', 'none'],
        ['attStmt', new Map<string, never>()],
        ['authData', authData],
      ]),
    );

    const id = isoBase64URL.fromBuffer(this.credentialId);
    return {
      id,
      rawId: id,
      type: 'public-key',
      response: {
        clientDataJSON: this.#clientData('webauthn.create', options.challenge),
        attestationObject: isoBase64URL.fromBuffer(attestationObject),
        transports: ['internal'],
      },
      clientExtensionResults: { credProps: { rk } },
    };
  }

  async authenticate(options: { challenge: string }, { uv = false } = {}): Promise<AuthenticationResponseJSON> {
    this.counter++;
    const clientData = this.#clientData('webauthn.get', options.challenge);

    const authData = concat(
      await sha256(encoder.encode(this.rpId)),
      new Uint8Array([0x01 | (uv ? 0x04 : 0)]),
      new Uint8Array([0, 0, 0, this.counter]),
    );
    const signedData = concat(authData, await sha256(isoBase64URL.toBuffer(clientData)));
    const signature =
      this.alg === 'ES256'
        ? rawToDer(
            new Uint8Array(
              await crypto.subtle.sign(
                { name: 'ECDSA', hash: 'SHA-256' },
                this.#keyPair.privateKey,
                signedData as BufferSource,
              ),
            ),
          )
        : new Uint8Array(
            await crypto.subtle.sign({ name: this.alg }, this.#keyPair.privateKey, signedData as BufferSource),
          );

    const id = isoBase64URL.fromBuffer(this.credentialId);
    return {
      id,
      rawId: id,
      type: 'public-key',
      response: {
        clientDataJSON: clientData,
        authenticatorData: isoBase64URL.fromBuffer(authData),
        signature: isoBase64URL.fromBuffer(signature),
      },
      clientExtensionResults: {},
    };
  }

  async #generateES256(): Promise<Uint8Array<ArrayBuffer>> {
    this.#keyPair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair;
    const jwk = (await crypto.subtle.exportKey('jwk', this.#keyPair.publicKey)) as JsonWebKey;

    return isoCBOR.encode(
      new Map<number, number | Uint8Array>([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, isoBase64URL.toBuffer(jwk.x!)],
        [-3, isoBase64URL.toBuffer(jwk.y!)],
      ]),
    );
  }

  /** ML-DSA keys are COSE AKP keys: kty 7, alg, and the raw public key as `pub` (-1) */
  async #generateMLDSA(name: keyof typeof ML_DSA_COSE_ALGS): Promise<Uint8Array<ArrayBuffer>> {
    this.#keyPair = (await crypto.subtle.generateKey({ name } as never, true, ['sign', 'verify'])) as CryptoKeyPair;
    const jwk = (await crypto.subtle.exportKey('jwk', this.#keyPair.publicKey)) as JsonWebKey & { pub: string };

    return isoCBOR.encode(
      new Map<number, number | Uint8Array>([
        [1, 7],
        [3, ML_DSA_COSE_ALGS[name]],
        [-1, isoBase64URL.toBuffer(jwk.pub)],
      ]),
    );
  }

  #clientData(type: string, challenge: string): string {
    return isoBase64URL.fromUTF8String(
      JSON.stringify({ type, challenge, origin: this.origin, crossOrigin: false }),
    );
  }
}
