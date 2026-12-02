
import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes } from 'crypto';
import { KEY_BUNDLE_TYPE } from '../Defaults/index.js';
import { generateKeyPairJS, sharedKeyJS, signJS, verifyJS } from './curve25519-js.js';
export { md5, hkdf } from 'whatsapp-rust-bridge';

// insure browser & node compatibility
const { subtle } = globalThis.crypto;

/** prefix version byte to the pub keys */
export const generateSignalPubKey = (pubKey) =>
    pubKey.length === 33 ? pubKey : Buffer.concat([KEY_BUNDLE_TYPE, pubKey]);

// Pure JavaScript Curve25519 implementation
export const Curve = {
    generateKeyPair: () => {
        const { private: privKey, public: pubKey } = generateKeyPairJS();

        return {
            private: Buffer.from(privKey),
            public: Buffer.from(pubKey)
        };
    },

    sharedKey: (privateKey, publicKey) =>
        Buffer.from(sharedKeyJS(privateKey, publicKey)),

    sign: (privateKey, buf) =>
        signJS(privateKey, buf),

    verify: (pubKey, message, signature) =>
        verifyJS(pubKey, message, signature)
};

export const signedKeyPair = (identityKeyPair, keyId) => {
    const preKey = Curve.generateKeyPair();
    const pubKey = generateSignalPubKey(preKey.public);
    const signature = Curve.sign(identityKeyPair.private, pubKey);
    return { keyPair: preKey, signature, keyId };
};

// Keep CurveJS export for compatibility
export const CurveJS = {
    generateKeyPair: () => {
        const { private: privKey, public: pubKey } = generateKeyPairJS();
        return { private: Buffer.from(privKey), public: Buffer.from(pubKey) };
    },
    sharedKey: (privateKey, publicKey) =>
        Buffer.from(sharedKeyJS(privateKey, publicKey)),
    sign: (privateKey, buf) => signJS(privateKey, buf),
    verify: (pubKey, message, signature) =>
        verifyJS(pubKey, message, signature)
};

const GCM_TAG_LENGTH = 128 >> 3;

/**
 * encrypt AES 256 GCM;
 * where the tag is suffixed to the ciphertext
 */
export function aesEncryptGCM(plaintext, key, iv, additionalData) {
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(additionalData);
    return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

/**
 * decrypt AES 256 GCM;
 * where the auth tag is suffixed to the ciphertext
 */
export function aesDecryptGCM(ciphertext, key, iv, additionalData) {
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    const enc = ciphertext.slice(0, ciphertext.length - GCM_TAG_LENGTH);
    const tag = ciphertext.slice(ciphertext.length - GCM_TAG_LENGTH);
    decipher.setAAD(additionalData);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(enc), decipher.final()]);
}

export function aesEncryptCTR(plaintext, key, iv) {
    const cipher = createCipheriv('aes-256-ctr', key, iv);
    return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

export function aesDecryptCTR(ciphertext, key, iv) {
    const decipher = createDecipheriv('aes-256-ctr', key, iv);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

/** decrypt AES 256 CBC; where the IV is prefixed to the buffer */
export function aesDecrypt(buffer, key) {
    return aesDecryptWithIV(buffer.subarray(16), key, buffer.subarray(0, 16));
}

/** decrypt AES 256 CBC */
export function aesDecryptWithIV(buffer, key, IV) {
    const aes = createDecipheriv('aes-256-cbc', key, IV);
    return Buffer.concat([aes.update(buffer), aes.final()]);
}

// encrypt AES 256 CBC; where a random IV is prefixed to the buffer
export function aesEncrypt(buffer, key) {
    const IV = randomBytes(16);
    const aes = createCipheriv('aes-256-cbc', key, IV);
    return Buffer.concat([IV, aes.update(buffer), aes.final()]);
}

// encrypt AES 256 CBC with a given IV
export function aesEncrypWithIV(buffer, key, IV) {
    const aes = createCipheriv('aes-256-cbc', key, IV);
    return Buffer.concat([aes.update(buffer), aes.final()]);
}

// sign HMAC using SHA 256
export function hmacSign(buffer, key, variant = 'sha256') {
    return createHmac(variant, key).update(buffer).digest();
}

export function sha256(buffer) {
    return createHash('sha256').update(buffer).digest();
}

export async function derivePairingCodeKey(pairingCode, salt) {
    const encoder = new TextEncoder();
    const pairingCodeBuffer = encoder.encode(pairingCode);
    const saltBuffer = new Uint8Array(salt instanceof Uint8Array ? salt : new Uint8Array(salt));

    const keyMaterial = await subtle.importKey(
        'raw',
        pairingCodeBuffer,
        { name: 'PBKDF2' },
        false,
        ['deriveBits']
    );

    const derivedBits = await subtle.deriveBits(
        {
            name: 'PBKDF2',
            salt: saltBuffer,
            iterations: 2 << 16,
            hash: 'SHA-256'
        },
        keyMaterial,
        32 * 8
    );

    return Buffer.from(derivedBits);
}

//# sourceMappingURL=crypto.js.map
