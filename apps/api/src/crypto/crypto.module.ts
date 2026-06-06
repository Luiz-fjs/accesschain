import { Global, Module } from '@nestjs/common';
import { IssuerKeyService } from './issuer-key.service.js';

@Global()
@Module({
  providers: [IssuerKeyService],
  exports: [IssuerKeyService],
})
export class CryptoModule {}
