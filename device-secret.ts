import { service } from "ziran";

/** Send the provider's documented wire request to its C implementation. */
export const request: (message: string) => string | undefined =
  service("device-secret");
