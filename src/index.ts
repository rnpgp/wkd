import { createApp } from "./app";
import type { Env } from "./config";

/**
 * Worker entrypoint. The application logic lives in createApp; this thin
 * wrapper only adapts the Cloudflare Worker fetch signature.
 */
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const app = createApp(env);
    return app.fetch(request);
  },
};

export { createApp } from "./app";
export type { AppOptions, WkdApp } from "./app";
export type { Env } from "./config";
