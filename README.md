# AccessChain

Sistema de controle de acesso para salas de agremiações universitárias baseado em **DIDs** e **Verifiable Credentials** (padrão W3C).

## Estrutura

```
accesschain/
├── packages/
│   ├── crypto/          # DID:key, VC-JWT, VP-JWT
│   └── shared-types/    # Tipos TypeScript compartilhados
├── apps/
│   ├── api/             # NestJS — porta 3000
│   ├── issuer-portal/   # Next.js — porta 3001
│   ├── holder-wallet/   # Next.js — porta 3002
│   └── verifier-terminal/# Next.js — porta 3003
├── database/
│   └── schema.sql
└── scripts/
    └── seed.ts
```

## Pré-requisitos

- Node.js >= 20
- Docker e Docker Compose

## Setup rápido

```bash
# Instalar dependências
npm install

# Subir PostgreSQL + pgAdmin
docker compose up -d

# Compilar pacotes
npm run build --workspace=@accesschain/shared-types
npm run build --workspace=@accesschain/crypto

# Rodar testes de criptografia
npm run test --workspace=@accesschain/crypto

# Popular issuers e salas
cp .env.example .env
npm run db:seed
```

## API (NestJS)

```bash
# Gerar Prisma Client
npm run prisma:generate --workspace=@accesschain/api

# Desenvolvimento
npm run api:dev
```

### Endpoints — Credentials

| Método | Rota | Descrição |
|--------|------|-----------|
| `POST` | `/credentials/issue` | Emite VC assinada |
| `GET` | `/credentials/:id` | Busca credencial por UUID |
| `POST` | `/credentials/:id/revoke` | Revoga credencial |
| `GET` | `/revocation/:vcId` | Consulta lista de revogação |

**Pré-requisito Membro:** exige VC `Aluno` ativa emitida pela UNIFESP.

## Serviços

| Serviço    | Porta |
|------------|-------|
| PostgreSQL | 5432  |
| pgAdmin    | 5050  |
| API        | 3000  |
| Issuer Portal | 3001 |
| Holder Wallet | 3002 |
| Verifier Terminal | 3003 |
