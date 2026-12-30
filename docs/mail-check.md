# Hourly mail check

PhishSOC can stop receiving or scanning mail without an error anywhere you would look. The mail check alerts your phone when that happens.

1. Every hour, PhishSOC emails itself at `phishsoc-mail-check@<your domain>`.
2. The message comes back through Email Routing and the normal receive code. It is stored, scanned and then deleted.
3. If it was received and scanned, PhishSOC records the time.
4. An outside uptime monitor reads `https://<your app>/mail-check` every 5 minutes. It alerts you unless the page says `mail check: ok`.

The page says ok only if a check passed in the last 75 minutes. So the alert also fires when the Worker is down, the hourly job stops, or the test message is lost. You hear about it at most about 80 minutes after the last check that passed.

A scan that fails is tried 3 times before it counts as a failure, because the classifier sometimes times out.

The test message never reaches an inbox, Today, search, MCP, a notification, a webhook or Claude. Its mailbox is hidden from every list. Mail from anyone else to that address is ignored.

## Set it up

1. Set `MAIL_CHECK_DOMAIN` in `wrangler.jsonc` to a domain that both sends and receives through this Worker, and deploy. An empty value turns the check off. It sends about 720 emails a month, which count toward [Email Service's included emails](https://developers.cloudflare.com/email-service/platform/pricing/).
2. Make the page public. In Cloudflare, go to **Zero Trust → Access controls → Applications**, edit the PhishSOC application, open **Destinations → Manage public paths**, and add `/mail-check` for the app's hostname. Select **Apply**, then **Save**. The page shows only "ok" or "failing". See [Cloudflare's steps](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/#make-specific-paths-public).
3. Open the page in a private window. It says `mail check: failing` until the first check passes, just after the next full hour.
4. Add a **keyword** monitor in your uptime service for that page. Alert when `mail check: ok` is missing. Don't use a plain "is it up" monitor: if step 2 is undone, the page turns into Cloudflare's sign-in page, which counts as up.
5. Send the alert to your phone, not to an address PhishSOC receives. An email alert about broken mail would never arrive.

## Test the alert

Remove `/mail-check` from the public paths. The monitor should alert within a few minutes. Put it back afterwards.

To test the whole chain, turn off the catch-all rule in Email Routing. Real mail to the domain is rejected while it's off, so choose a quiet time. The alert comes within about 80 minutes.

## When it alerts

Open the page first. If it doesn't load, the Worker or Access is the problem.

If it says `failing`, search the Worker's logs for `mail check:`.

| Log line | Meaning |
| --- | --- |
| `send failed` | The test email couldn't be sent. Check Email Sending for the domain. |
| `the scan failed`, `the classifier gave no answer` | Mail arrives but isn't scanned. Check Workers AI and the classifier model in the org settings. |
| `a blocklist rule stopped it` | An org or domain blocklist rule matches your own domain. |
| Nothing since the last full hour | The message was sent but never arrived. Check Email Routing and its catch-all rule. |

## Limits

- It checks one domain. A routing problem on another domain isn't noticed.
- It doesn't check the deep scan, which runs after delivery.
- If the org allowlist includes the domain, the scan ends at the allowlist and the classifier isn't checked.
