import { Controller, Get, Param } from '@nestjs/common';
import { CredentialsService } from './credentials.service.js';

@Controller('revocation')
export class RevocationController {
  constructor(private readonly credentialsService: CredentialsService) {}

  /** Consulta pública se uma VC está revogada (por vcId / urn:uuid:...) */
  @Get(':vcId')
  checkRevocation(@Param('vcId') vcId: string) {
    const decoded = decodeURIComponent(vcId);
    return this.credentialsService.checkRevocation(decoded);
  }
}
