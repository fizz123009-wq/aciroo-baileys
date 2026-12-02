import * as nodeCrypto from 'crypto';
import { generateKeyPairJS } from '../../Utils/curve25519-js.js';

export function generateSenderKey() {
    return nodeCrypto.randomBytes(32);
}

export function generateSenderKeyId() {
    return nodeCrypto.randomInt(2147483647);
}

export function generateSenderSigningKey(key) {
    if (!key) {
        const generated = generateKeyPairJS();

        return {
            public: Buffer.from(generated.public),
            private: Buffer.from(generated.private)
        };
    }

    return {
        public: Buffer.from(key.pubKey ?? key.public),
        private: Buffer.from(key.privKey ?? key.private)
    };
}
