import {
  entropyToMnemonic,
  generateMnemonic,
  mnemonicToEntropy,
  validateMnemonic,
} from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";

globalThis.OrbitRecoveryWords = Object.freeze({
  generate: () => generateMnemonic(wordlist, 256),
  entropyToMnemonic: (entropy) => entropyToMnemonic(entropy, wordlist),
  mnemonicToEntropy: (mnemonic) => mnemonicToEntropy(mnemonic, wordlist),
  validate: (mnemonic) => validateMnemonic(mnemonic, wordlist),
});
