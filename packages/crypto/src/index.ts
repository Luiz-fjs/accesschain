export {
  generateDIDKey,
  publicKeyToDID,
  didToPublicKey,
  publicKeyToJwk,
  privateKeyToJwk,
  keyPairFromPrivateKey,
} from './did.js';

export { signVC, verifyVC } from './vc.js';
export type { SignVCInput, SignVCResult, VerifyVCResult } from './vc.js';

export { createVP, verifyVP, VP_EXPIRATION_SECONDS } from './vp.js';
export type { CreateVPInput, VerifyVPResult } from './vp.js';
