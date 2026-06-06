-- AccessChain — Schema PostgreSQL
-- Sistema de controle de acesso com DIDs e VCs para agremiações UNIFESP

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ============================================================
-- ENUMS
-- ============================================================

CREATE TYPE issuer_type AS ENUM ('unifesp', 'agremiacao');
CREATE TYPE credential_type AS ENUM (
  'Aluno', 'Coordenacao', 'Colaborador', 'Membro', 'Visitante'
);
CREATE TYPE credential_status AS ENUM ('active', 'revoked', 'expired', 'used');
CREATE TYPE visitor_request_status AS ENUM ('pending', 'approved', 'rejected', 'expired');
CREATE TYPE weekday AS ENUM (
  'monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday'
);

-- ============================================================
-- ISSUERS (emissores de credenciais)
-- ============================================================

CREATE TABLE issuers (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  slug          VARCHAR(50) UNIQUE NOT NULL,
  name          VARCHAR(100) NOT NULL,
  type          issuer_type NOT NULL,
  did           VARCHAR(200) UNIQUE NOT NULL,
  public_key    TEXT NOT NULL,          -- JWK público (JSON)
  private_key   TEXT NOT NULL,          -- chave privada criptografada com AES-256
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================
-- SALAS (uma por agremiação)
-- ============================================================

CREATE TABLE rooms (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  slug          VARCHAR(50) UNIQUE NOT NULL,
  name          VARCHAR(100) NOT NULL,
  issuer_id     UUID NOT NULL REFERENCES issuers(id),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================
-- CREDENCIAIS EMITIDAS
-- ============================================================

CREATE TABLE credentials (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  vc_id             VARCHAR(200) UNIQUE NOT NULL,   -- urn:uuid:...
  type              credential_type NOT NULL,
  status            credential_status NOT NULL DEFAULT 'active',
  issuer_id         UUID NOT NULL REFERENCES issuers(id),
  issuer_did        VARCHAR(200) NOT NULL,
  holder_did        VARCHAR(200) NOT NULL,
  holder_name       VARCHAR(200),
  holder_email      VARCHAR(200),
  vc_jwt            TEXT NOT NULL,
  room_id           UUID REFERENCES rooms(id),
  weekday           weekday,
  start_time        TIME,           -- janela Colaborador (ex: 09:00)
  end_time          TIME,           -- janela Colaborador (ex: 16:00)
  expires_at        TIMESTAMPTZ,
  used_at           TIMESTAMPTZ,    -- Visitante single-use
  revoked_at        TIMESTAMPTZ,
  revocation_reason TEXT,
  metadata          JSONB DEFAULT '{}',
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_credentials_holder_did ON credentials(holder_did);
CREATE INDEX idx_credentials_status ON credentials(status);
CREATE INDEX idx_credentials_type ON credentials(type);

-- ============================================================
-- LISTA DE REVOGAÇÃO (consulta pública)
-- ============================================================

CREATE TABLE revocations (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  vc_id         VARCHAR(200) UNIQUE NOT NULL REFERENCES credentials(vc_id),
  revoked_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  reason        TEXT
);

-- ============================================================
-- NONCES DE APRESENTAÇÃO (anti-replay do Verifier)
-- ============================================================

CREATE TABLE presentation_nonces (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  nonce         VARCHAR(100) UNIQUE NOT NULL,
  room_id       UUID NOT NULL REFERENCES rooms(id),
  expires_at    TIMESTAMPTZ NOT NULL,
  used_at       TIMESTAMPTZ,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_nonces_expires ON presentation_nonces(expires_at);

-- ============================================================
-- SOLICITAÇÕES DE VISITANTE (fluxo de aprovação por email)
-- ============================================================

CREATE TABLE visitor_requests (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  visitor_name    VARCHAR(200) NOT NULL,
  visitor_email   VARCHAR(200) NOT NULL,
  room_id         UUID NOT NULL REFERENCES rooms(id),
  issuer_id       UUID NOT NULL REFERENCES issuers(id),
  requested_by    VARCHAR(200),         -- DID do membro solicitante
  status          visitor_request_status NOT NULL DEFAULT 'pending',
  approval_token  VARCHAR(200) UNIQUE NOT NULL,
  approved_by     VARCHAR(200),         -- DID do membro que aprovou
  credential_id   UUID REFERENCES credentials(id),
  expires_at      TIMESTAMPTZ NOT NULL,
  approved_at     TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ============================================================
-- LOG DE ACESSOS (terminal Verifier)
-- ============================================================

CREATE TABLE access_logs (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  room_id       UUID NOT NULL REFERENCES rooms(id),
  holder_did    VARCHAR(200) NOT NULL,
  credential_type credential_type,
  granted       BOOLEAN NOT NULL,
  reason        TEXT,
  vp_jti        VARCHAR(200),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_access_logs_room ON access_logs(room_id, created_at DESC);
