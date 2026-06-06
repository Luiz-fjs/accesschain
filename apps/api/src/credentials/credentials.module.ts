import { Module } from '@nestjs/common';
import { CredentialsController } from './credentials.controller.js';
import { CredentialsService } from './credentials.service.js';
import { RevocationController } from './revocation.controller.js';

@Module({
  controllers: [CredentialsController, RevocationController],
  providers: [CredentialsService],
  exports: [CredentialsService],
})
export class CredentialsModule {}
