import type { Env } from "./config";
import { resolveServiceName } from "./config";

/**
 * Best-effort mailbox notice when a key is published or revoked. Delivery is
 * only attempted when both the EMAIL binding and EMAIL_FROM are configured;
 * failures never affect the API response.
 */
export async function notifyKeyChange(
  env: Env,
  action: "published" | "revoked",
  domain: string,
  localparts: string[],
  fingerprint?: string,
): Promise<void> {
  if (!env.EMAIL || !env.EMAIL_FROM) return;
  const service = resolveServiceName(env);
  const binding = env.EMAIL;
  const from = env.EMAIL_FROM;
  await Promise.all(
    localparts.map(async (localpart) => {
      const to = `${localpart}@${domain}`;
      const subject =
        action === "published"
          ? `OpenPGP key published for ${to}`
          : `OpenPGP key removed for ${to}`;
      const text =
        action === "published"
          ? `A public key${fingerprint ? ` (${fingerprint})` : ""} for ${to} has been published in the ${service} Web Key Directory.`
          : `A public key for ${to} has been removed from the ${service} Web Key Directory.`;
      try {
        await binding.send({
          from,
          to,
          subject,
          text,
        });
      } catch {
        // Notification delivery is optional and best effort.
      }
    }),
  );
}
