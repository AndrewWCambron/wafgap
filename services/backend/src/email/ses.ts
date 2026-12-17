/**
 * Sends one email through Amazon SES (API v2), with the configuration set (suppression of
 * bounced and complained addresses). The SDK retries throttling and 5xx itself.
 *
 * Permanent refusals (an address SES won't send to, an unverified identity, a paused or
 * suspended account) come back as { ok: false } so the job records the week instead of retrying
 * into the DLQ; anything else throws and SQS retries. The recipient is never logged.
 */
import { SendEmailCommand, SESv2Client } from '@aws-sdk/client-sesv2';
import type { DigestEmail } from './digest.js';

export type SendResult = { ok: true } | { ok: false; reason: string };
export type EmailSender = (to: string, email: DigestEmail) => Promise<SendResult>;

const PERMANENT = new Set(['MessageRejected', 'MailFromDomainNotVerifiedException', 'AccountSuspendedException', 'SendingPausedException', 'NotFoundException', 'BadRequestException']);

export function createSesSender(opts: { from: string; configurationSet: string; client?: Pick<SESv2Client, 'send'> }): EmailSender {
  const client = opts.client ?? new SESv2Client({});
  return async (to, email) => {
    try {
      await client.send(
        new SendEmailCommand({
          FromEmailAddress: opts.from,
          Destination: { ToAddresses: [to] },
          ConfigurationSetName: opts.configurationSet,
          Content: {
            Simple: {
              Subject: { Data: email.subject, Charset: 'UTF-8' },
              Body: { Text: { Data: email.text, Charset: 'UTF-8' }, Html: { Data: email.html, Charset: 'UTF-8' } },
              Headers: email.headers,
            },
          },
        }),
      );
      return { ok: true };
    } catch (err) {
      const name = err instanceof Error ? err.name : '';
      if (PERMANENT.has(name)) return { ok: false, reason: name };
      throw new Error(`SES send failed: ${name || 'unknown error'}`); // the name only: messages can quote the address
    }
  };
}
