import {
  Body,
  Controller,
  Get,
  Param,
  ParseUUIDPipe,
  Post,
} from '@nestjs/common';
import { CredentialsService } from './credentials.service.js';
import { IssueCredentialDto } from './dto/issue-credential.dto.js';
import { RevokeCredentialDto } from './dto/revoke-credential.dto.js';

@Controller('credentials')
export class CredentialsController {
  constructor(private readonly credentialsService: CredentialsService) {}

  /** Emite uma nova Verifiable Credential */
  @Post('issue')
  issue(@Body() dto: IssueCredentialDto) {
    return this.credentialsService.issue(dto);
  }

  /** Busca credencial pelo UUID interno */
  @Get(':id')
  findById(@Param('id', ParseUUIDPipe) id: string) {
    return this.credentialsService.findById(id);
  }

  /** Revoga uma credencial */
  @Post(':id/revoke')
  revoke(
    @Param('id', ParseUUIDPipe) id: string,
    @Body() dto: RevokeCredentialDto,
  ) {
    return this.credentialsService.revoke(id, dto.reason);
  }
}
