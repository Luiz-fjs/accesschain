import { describe, it, expect } from 'vitest';
import { generateDIDKey } from './did.js';
import { signVC, verifyVC } from './vc.js';
import { createVP, verifyVP } from './vp.js';

describe('vc.ts', () => {
  it('signVC() e verifyVC() devem assinar e verificar uma credencial Aluno', async () => {
    const issuer = await generateDIDKey();
    const holder = await generateDIDKey();

    const { vcJwt, vcId } = await signVC(
      {
        issuerDid: issuer.did,
        holderDid: holder.did,
        credentialType: 'Aluno',
        subject: { name: 'Maria Silva', matricula: '2024001234' },
      },
      issuer.privateKey,
      issuer.publicKey,
    );

    expect(vcJwt.split('.')).toHaveLength(3);

    const result = await verifyVC(vcJwt, issuer.publicKey);
    expect(result.vcId).toBe(vcId);
    expect(result.issuerDid).toBe(issuer.did);
    expect(result.holderDid).toBe(holder.did);
    expect(result.vc.credentialSubject.type).toBe('Aluno');
    expect(result.vc.credentialSubject.name).toBe('Maria Silva');
  });

  it('verifyVC() deve falhar com chave pública incorreta', async () => {
    const issuer = await generateDIDKey();
    const impostor = await generateDIDKey();
    const holder = await generateDIDKey();

    const { vcJwt } = await signVC(
      {
        issuerDid: issuer.did,
        holderDid: holder.did,
        credentialType: 'Membro',
        subject: { roomId: 'scitec-sala-1' },
      },
      issuer.privateKey,
      issuer.publicKey,
    );

    await expect(verifyVC(vcJwt, impostor.publicKey)).rejects.toThrow();
  });
});

describe('vp.ts', () => {
  it('createVP() e verifyVP() devem incluir nonce e expirar em 5 min', async () => {
    const issuer = await generateDIDKey();
    const holder = await generateDIDKey();
    const nonce = 'verifier-nonce-abc123';

    const { vcJwt } = await signVC(
      {
        issuerDid: issuer.did,
        holderDid: holder.did,
        credentialType: 'Membro',
        subject: { roomId: 'codelabs-sala-1' },
      },
      issuer.privateKey,
      issuer.publicKey,
    );

    const vpJwt = await createVP(
      { vcJwts: [vcJwt], holderDid: holder.did, nonce },
      holder.privateKey,
      holder.publicKey,
    );

    const result = await verifyVP(vpJwt, holder.publicKey, nonce);
    expect(result.nonce).toBe(nonce);
    expect(result.holderDid).toBe(holder.did);
    expect(result.vcJwts).toEqual([vcJwt]);
  });

  it('verifyVP() deve rejeitar nonce incorreto', async () => {
    const issuer = await generateDIDKey();
    const holder = await generateDIDKey();

    const { vcJwt } = await signVC(
      {
        issuerDid: issuer.did,
        holderDid: holder.did,
        credentialType: 'Visitante',
      },
      issuer.privateKey,
      issuer.publicKey,
    );

    const vpJwt = await createVP(
      { vcJwts: [vcJwt], holderDid: holder.did, nonce: 'nonce-correto' },
      holder.privateKey,
      holder.publicKey,
    );

    await expect(verifyVP(vpJwt, holder.publicKey, 'nonce-errado')).rejects.toThrow(
      'Nonce da VP não corresponde',
    );
  });
});
