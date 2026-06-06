import { createDecipheriv, createHash } from 'node:crypto';
import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { Issuer } from '@prisma/client';

interface EncryptedKeyPayload {
  iv: string;
  tag: string;
  data: string;
}

/**
 * Serviço de descriptografia das chaves privadas dos Issuers.
 * As chaves são armazenadas no banco criptografadas com AES-256-GCM.
 */
@Injectable()
export class IssuerKeyService {
  constructor(private readonly config: ConfigService) {}

  /** Descriptografa a chave privada Ed25519 de um Issuer */
  decryptPrivateKey(issuer: Issuer): Uint8Array {
    const secret =
      this.config.get<string>('ISSUER_KEY_ENCRYPTION_SECRET') ??
      'dev-secret-change-in-production-32b';

    const payload = JSON.parse(issuer.privateKey) as EncryptedKeyPayload;
    const key = createHash('sha256').update(secret).digest();
    const iv = Buffer.from(payload.iv, 'hex');
    const authTag = Buffer.from(payload.tag, 'hex');
    const encrypted = Buffer.from(payload.data, 'hex');

    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(authTag);
    const decrypted = Buffer.concat([
      decipher.update(encrypted),
      decipher.final(),
    ]);

    return new Uint8Array(decrypted);
  }

  /** Extrai chave pública Ed25519 do JWK armazenado no banco */
  parsePublicKey(issuer: Issuer): Uint8Array {
    const jwk = JSON.parse(issuer.publicKey) as { x: string };
    return new Uint8Array(Buffer.from(jwk.x, 'base64url'));
  }
}
