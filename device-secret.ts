import { service } from "ziran/host";

/** Send the provider's documented wire request to its C implementation. */
export const request: (message: string) => string | undefined =
  service("device-secret");
