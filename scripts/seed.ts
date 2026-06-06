/**
 * Script de seed — cria os Issuers iniciais com pares de chaves Ed25519 e DIDs.
 * Executar após subir o PostgreSQL: npm run db:seed
 */
import { createCipheriv, randomBytes, createHash } from 'node:crypto';
import pg from 'pg';
import { generateDIDKey, publicKeyToJwk } from '../packages/crypto/src/index.js';

const { Client } = pg;

/** Emissores do sistema AccessChain */
const ISSUERS = [
  { slug: 'unifesp', name: 'UNIFESP', type: 'unifesp' as const },
  { slug: 'scitec-jr', name: 'Scitec JR', type: 'agremiacao' as const },
  { slug: 'codebloco', name: 'CodeBloco', type: 'agremiacao' as const },
  { slug: 'codelabs', name: 'CodeLabs', type: 'agremiacao' as const },
  { slug: 'enactus', name: 'Enactus', type: 'agremiacao' as const },
  { slug: 'aaja', name: 'AAJA', type: 'agremiacao' as const },
];

/** Salas vinculadas às agremiações */
const ROOMS = [
  { slug: 'scitec-sala-1', name: 'Sala Scitec JR', issuerSlug: 'scitec-jr' },
  { slug: 'codebloco-sala-1', name: 'Sala CodeBloco', issuerSlug: 'codebloco' },
  { slug: 'codelabs-sala-1', name: 'Sala CodeLabs', issuerSlug: 'codelabs' },
  { slug: 'enactus-sala-1', name: 'Sala Enactus', issuerSlug: 'enactus' },
  { slug: 'aaja-sala-1', name: 'Sala AAJA', issuerSlug: 'aaja' },
];

/** Criptografa a chave privada do Issuer com AES-256-GCM */
function encryptPrivateKey(privateKey: Uint8Array, secret: string): string {
  const key = createHash('sha256').update(secret).digest();
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(privateKey), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return JSON.stringify({
    iv: iv.toString('hex'),
    tag: authTag.toString('hex'),
    data: encrypted.toString('hex'),
  });
}

async function main(): Promise<void> {
  const databaseUrl =
    process.env.DATABASE_URL ??
    'postgresql://accesschain:accesschain_dev@localhost:5432/accesschain';
  const encryptionSecret =
    process.env.ISSUER_KEY_ENCRYPTION_SECRET ?? 'dev-secret-change-in-production-32b';

  const client = new Client({ connectionString: databaseUrl });
  await client.connect();

  console.log('🌱 Iniciando seed do AccessChain...\n');

  const issuerIds = new Map<string, string>();

  for (const issuer of ISSUERS) {
    const keyPair = await generateDIDKey();
    const publicJwk = JSON.stringify(publicKeyToJwk(keyPair.publicKey));
    const encryptedPrivate = encryptPrivateKey(keyPair.privateKey, encryptionSecret);

    const result = await client.query(
      `INSERT INTO issuers (slug, name, type, did, public_key, private_key)
       VALUES ($1, $2, $3, $4, $5, $6)
       ON CONFLICT (slug) DO UPDATE SET
         did = EXCLUDED.did,
         public_key = EXCLUDED.public_key,
         private_key = EXCLUDED.private_key
       RETURNING id`,
      [issuer.slug, issuer.name, issuer.type, keyPair.did, publicJwk, encryptedPrivate],
    );

    issuerIds.set(issuer.slug, result.rows[0].id as string);
    console.log(`  ✓ Issuer: ${issuer.name} → ${keyPair.did}`);
  }

  for (const room of ROOMS) {
    const issuerId = issuerIds.get(room.issuerSlug);
    if (!issuerId) continue;

    await client.query(
      `INSERT INTO rooms (slug, name, issuer_id)
       VALUES ($1, $2, $3)
       ON CONFLICT (slug) DO UPDATE SET name = EXCLUDED.name`,
      [room.slug, room.name, issuerId],
    );
    console.log(`  ✓ Sala: ${room.name}`);
  }

  await client.end();
  console.log('\n✅ Seed concluído com sucesso!');
}

main().catch((err: unknown) => {
  console.error('❌ Erro no seed:', err);
  process.exit(1);
});
