# Hourly mail check

PhishSOC can stop receiving or scanning mail without an error anywhere you would look. The mail check alerts your phone when that happens.

1. Every hour, PhishSOC emails itself at `phishsoc-mail-check@<your domain>`.
2. The message comes back through Email Routing and the normal receive code. It is stored, scanned and then deleted.
3. If it was received and scanned, PhishSOC pings [Healthchecks.io](https://healthchecks.io).
4. Healthchecks.io alerts you when a ping is late. It runs outside Cloudflare, so you also hear about it when the Worker is down or the hourly job stops.

A scan that fails is tried 3 times, because the classifier sometimes times out. After the third failure PhishSOC reports it to Healthchecks.io with the reason, so that alert comes right away. A lost message is noticed 15 minutes after the next ping was due.

PhishSOC makes the call, so nothing in it has to be public. The ping carries no mail content.

The test message never reaches an inbox, Today, search, MCP, a notification, a webhook or Claude. Its mailbox is hidden from every list. Mail from anyone else to that address is ignored.

## Set it up

1. At [healthchecks.io](https://healthchecks.io), create a check. Set the period to **1 hour** and the grace time to **15 minutes**.
2. Under **Integrations**, add something that reaches your phone, such as ntfy, Pushover, Telegram or Signal. Don't rely on an email address that PhishSOC receives: an email alert about broken mail would never arrive.
3. Set `MAIL_CHECK_DOMAIN` in `wrangler.jsonc` to a domain that both sends and receives through this Worker. The check sends about 720 emails a month, which count toward [Email Service's included emails](https://developers.cloudflare.com/email-service/platform/pricing/).
4. Copy the check's ping URL and store it as a Worker secret:

   ```bash
   wrangler secret put MAIL_CHECK_PING_URL
   ```

   In the Cloudflare dashboard, this is Worker → Settings → Variables & Secrets, with type **Secret**.

The first ping arrives just after the next full hour. Without the secret or the domain, the check is off.

## Test the alert

Turn off the catch-all rule in Email Routing. Real mail to the domain is rejected while it's off, so choose a quiet time. The alert comes 15 minutes after the next ping was due. Turn the rule back on afterwards.

## When it alerts

If Healthchecks.io shows a reason, start there. If not, search the Worker's logs for `mail check:`.

| Reason or log line | Meaning |
| --- | --- |
| `send failed` | The test email couldn't be sent. Check Email Sending for the domain. |
| `the scan failed`, `the classifier gave no answer` | Mail arrives but isn't scanned. Check Workers AI and the classifier model in the org settings. |
| `a blocklist rule stopped it` | An org or domain blocklist rule matches your own domain. |
| `ping ... failed` or `ping ... returned` | Mail works, but PhishSOC couldn't reach Healthchecks.io. |
| Nothing since the last full hour | The message never arrived, or the Worker is down. Open PhishSOC, then check Email Routing and its catch-all rule. |

## Limits

- It checks one domain. A routing problem on another domain isn't noticed.
- It doesn't check the deep scan, which runs after delivery.
- If the org allowlist includes the domain, the scan ends at the allowlist and the classifier isn't checked.
