import { combine, split } from "shamir-secret-sharing";

globalThis.OrbitSocialRecovery = Object.freeze({
  split: async (secret) => split(secret, 3, 2),
  combine: async (shares) => combine(shares),
});
