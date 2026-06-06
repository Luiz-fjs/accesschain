import {
  BadRequestException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { signVC } from '@accesschain/crypto';
import type { DID } from '@accesschain/shared-types';
import {
  CredentialStatus,
  CredentialType,
  IssuerType,
  Prisma,
  type Credential,
  type Issuer,
  type Room,
} from '@prisma/client';
import { IssuerKeyService } from '../crypto/issuer-key.service.js';
import { PrismaService } from '../prisma/prisma.service.js';
import type { IssueCredentialDto } from './dto/issue-credential.dto.js';

/** Slug fixo da UNIFESP para verificação de pré-requisitos */
const UNIFESP_SLUG = 'unifesp';

@Injectable()
export class CredentialsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly issuerKeys: IssuerKeyService,
  ) {}

  /** Emite uma nova Verifiable Credential assinada pelo Issuer */
  async issue(dto: IssueCredentialDto) {
    const issuer = await this.prisma.issuer.findUnique({
      where: { slug: dto.issuerSlug },
    });

    if (!issuer) {
      throw new NotFoundException(`Issuer "${dto.issuerSlug}" não encontrado`);
    }

    this.validateIssuerCanIssue(issuer, dto.credentialType);

    let room: Room | null = null;
    if (dto.roomId) {
      room = await this.prisma.room.findUnique({ where: { id: dto.roomId } });
      if (!room) {
        throw new NotFoundException(`Sala "${dto.roomId}" não encontrada`);
      }
      if (room.issuerId !== issuer.id && dto.credentialType !== 'Colaborador') {
        throw new BadRequestException(
          'A sala informada não pertence a este emissor',
        );
      }
    }

    if (dto.credentialType === 'Membro') {
      await this.assertActiveAlunoFromUnifesp(dto.holderDid);
    }

    if (['Membro', 'Colaborador', 'Visitante'].includes(dto.credentialType) && !dto.roomId) {
      throw new BadRequestException(
        `Credencial ${dto.credentialType} requer roomId`,
      );
    }

    if (dto.credentialType === 'Colaborador') {
      if (!dto.weekday || !dto.startTime || !dto.endTime) {
        throw new BadRequestException(
          'Colaborador requer weekday, startTime e endTime',
        );
      }
    }

    const expirationDate = this.resolveExpirationDate(dto);
    const accessRule = this.buildAccessRule(dto, room);

    const privateKey = this.issuerKeys.decryptPrivateKey(issuer);
    const publicKey = this.issuerKeys.parsePublicKey(issuer);

    const { vcJwt, vcId } = await signVC(
      {
        issuerDid: issuer.did as DID,
        holderDid: dto.holderDid as DID,
        credentialType: dto.credentialType,
        expirationDate,
        subject: {
          ...(dto.holderName ? { name: dto.holderName } : {}),
          ...(dto.holderEmail ? { email: dto.holderEmail } : {}),
          ...(accessRule ? { accessRule } : {}),
          ...dto.subject,
        },
      },
      privateKey,
      publicKey,
    );

    const credential = await this.prisma.credential.create({
      data: {
        vcId,
        type: dto.credentialType,
        status: CredentialStatus.active,
        issuerId: issuer.id,
        issuerDid: issuer.did,
        holderDid: dto.holderDid,
        holderName: dto.holderName,
        holderEmail: dto.holderEmail,
        vcJwt,
        roomId: dto.roomId,
        weekday: dto.weekday ?? null,
        startTime: dto.startTime ? this.parseTime(dto.startTime) : null,
        endTime: dto.endTime ? this.parseTime(dto.endTime) : null,
        expiresAt: expirationDate ? new Date(expirationDate) : null,
        metadata: (dto.subject ?? {}) as Prisma.InputJsonValue,
      },
      include: {
        issuer: { select: { slug: true, name: true } },
        room: { select: { slug: true, name: true } },
      },
    });

    return this.toResponse(credential);
  }

  /** Busca credencial pelo UUID interno */
  async findById(id: string) {
    const credential = await this.prisma.credential.findUnique({
      where: { id },
      include: {
        issuer: { select: { slug: true, name: true } },
        room: { select: { slug: true, name: true } },
        revocation: true,
      },
    });

    if (!credential) {
      throw new NotFoundException(`Credencial "${id}" não encontrada`);
    }

    return this.toResponse(credential);
  }

  /** Revoga uma credencial e registra na lista de revogação */
  async revoke(id: string, reason?: string) {
    const credential = await this.prisma.credential.findUnique({
      where: { id },
    });

    if (!credential) {
      throw new NotFoundException(`Credencial "${id}" não encontrada`);
    }

    if (credential.status === CredentialStatus.revoked) {
      throw new BadRequestException('Credencial já está revogada');
    }

    const now = new Date();

    const updated = await this.prisma.$transaction(async (tx) => {
      const cred = await tx.credential.update({
        where: { id },
        data: {
          status: CredentialStatus.revoked,
          revokedAt: now,
          revocationReason: reason,
        },
        include: {
          issuer: { select: { slug: true, name: true } },
          room: { select: { slug: true, name: true } },
        },
      });

      await tx.revocation.upsert({
        where: { vcId: credential.vcId },
        create: {
          vcId: credential.vcId,
          revokedAt: now,
          reason,
        },
        update: {
          revokedAt: now,
          reason,
        },
      });

      return cred;
    });

    return this.toResponse(updated);
  }

  /** Consulta pública da lista de revogação por vcId */
  async checkRevocation(vcId: string) {
    const revocation = await this.prisma.revocation.findUnique({
      where: { vcId },
    });

    if (!revocation) {
      return { vcId, revoked: false };
    }

    return {
      vcId,
      revoked: true,
      revokedAt: revocation.revokedAt.toISOString(),
      reason: revocation.reason ?? undefined,
    };
  }

  /**
   * Pré-requisito Membro: holder deve ter VC Aluno ativa emitida pela UNIFESP.
   */
  private async assertActiveAlunoFromUnifesp(holderDid: string): Promise<void> {
    const unifesp = await this.prisma.issuer.findUnique({
      where: { slug: UNIFESP_SLUG },
    });

    if (!unifesp) {
      throw new BadRequestException('Issuer UNIFESP não configurado no sistema');
    }

    const now = new Date();

    const alunoVc = await this.prisma.credential.findFirst({
      where: {
        holderDid,
        type: CredentialType.Aluno,
        issuerId: unifesp.id,
        status: CredentialStatus.active,
        OR: [{ expiresAt: null }, { expiresAt: { gt: now } }],
      },
    });

    if (!alunoVc) {
      throw new BadRequestException(
        'Holder não possui VC Aluno ativa emitida pela UNIFESP — pré-requisito para Membro',
      );
    }
  }

  /** Valida se o tipo de emissor pode emitir o tipo de credencial */
  private validateIssuerCanIssue(
    issuer: Issuer,
    credentialType: CredentialType,
  ): void {
    const unifespTypes: CredentialType[] = [
      CredentialType.Aluno,
      CredentialType.Coordenacao,
      CredentialType.Colaborador,
    ];
    const agremiacaoTypes: CredentialType[] = [
      CredentialType.Membro,
      CredentialType.Visitante,
    ];

    if (issuer.type === IssuerType.unifesp && !unifespTypes.includes(credentialType)) {
      throw new BadRequestException(
        'UNIFESP só pode emitir credenciais Aluno, Coordenacao ou Colaborador',
      );
    }

    if (
      issuer.type === IssuerType.agremiacao &&
      !agremiacaoTypes.includes(credentialType)
    ) {
      throw new BadRequestException(
        'Agremiações só podem emitir credenciais Membro ou Visitante',
      );
    }
  }

  private resolveExpirationDate(dto: IssueCredentialDto): string | undefined {
    if (dto.expirationDate) return dto.expirationDate;

    if (dto.credentialType === 'Visitante') {
      const expires = new Date();
      expires.setHours(expires.getHours() + 24);
      return expires.toISOString();
    }

    return undefined;
  }

  private buildAccessRule(
    dto: IssueCredentialDto,
    room: Room | null,
  ): Record<string, unknown> | undefined {
    switch (dto.credentialType) {
      case 'Coordenacao':
        return { unrestricted: true };
      case 'Membro':
      case 'Visitante':
        return {
          roomId: dto.roomId,
          ...(dto.credentialType === 'Visitante' ? { singleUse: true } : {}),
        };
      case 'Colaborador':
        return {
          roomId: dto.roomId,
          weekday: dto.weekday,
          startTime: dto.startTime,
          endTime: dto.endTime,
        };
      default:
        return room ? { roomId: dto.roomId } : undefined;
    }
  }

  /** Converte HH:mm para Date compatível com coluna TIME do PostgreSQL */
  private parseTime(time: string): Date {
    return new Date(`1970-01-01T${time}:00.000Z`);
  }

  private toResponse(
    credential: Credential & {
      issuer?: { slug: string; name: string };
      room?: { slug: string; name: string } | null;
      revocation?: { revokedAt: Date; reason: string | null } | null;
    },
  ) {
    return {
      id: credential.id,
      vcId: credential.vcId,
      type: credential.type,
      status: credential.status,
      issuerDid: credential.issuerDid,
      holderDid: credential.holderDid,
      holderName: credential.holderName,
      holderEmail: credential.holderEmail,
      vcJwt: credential.vcJwt,
      roomId: credential.roomId,
      weekday: credential.weekday,
      startTime: credential.startTime
        ? credential.startTime.toISOString().slice(11, 16)
        : null,
      endTime: credential.endTime
        ? credential.endTime.toISOString().slice(11, 16)
        : null,
      expiresAt: credential.expiresAt?.toISOString() ?? null,
      revokedAt: credential.revokedAt?.toISOString() ?? null,
      revocationReason: credential.revocationReason,
      createdAt: credential.createdAt.toISOString(),
      issuer: credential.issuer,
      room: credential.room,
      revoked: credential.status === CredentialStatus.revoked,
    };
  }
}
