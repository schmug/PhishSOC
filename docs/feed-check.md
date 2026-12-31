# Feed check

A threat feed can stop when its provider moves the list, asks for a key or shuts down. PhishSOC keeps working without it, so nothing looks wrong, but links on that list are no longer caught. The feed check alerts you when that happens.

Every hour, after PhishSOC refreshes the feeds, it pings [Healthchecks.io](https://healthchecks.io). If a feed has stopped, the ping says which one. Healthchecks.io then alerts you, and tells you again when the feed is back.

A feed counts as stopped after two missed refreshes, and at least 6 hours, so one bad download doesn't alert:

| Feed | Refreshed every | Alert after |
| --- | --- | --- |
| URLhaus | 1 hour | 6 hours |
| OpenPhish | 6 hours | 12 hours |
| Spamhaus DROP | 12 hours | 24 hours |

The data from the last good download is kept for at least a day, so the alert comes before it runs out. Feeds you add in settings are checked too. An empty list counts as a missed refresh. A new feed that has never downloaded alerts at once, and so does a missing `URLHAUS_AUTH_KEY`.

The ping carries feed names and how long ago each was last downloaded. It never carries a feed's address or key.

## Set it up

1. At [healthchecks.io](https://healthchecks.io), create a check. Use a separate one from the [mail check](mail-check.md). Set the period to **1 hour** and the grace time to **2 hours**.
2. Copy the check's ping URL and store it as a Worker secret:

   ```bash
   wrangler secret put FEED_CHECK_PING_URL
   ```

   In the Cloudflare dashboard, this is Worker → Settings → Variables & Secrets, with type **Secret**.

The first ping arrives a few minutes after the next full hour. Without the secret, feeds still refresh but nobody is told when one stops.

## When it alerts

| What Healthchecks.io shows | Meaning |
| --- | --- |
| `<feed>: last downloaded N hours ago` | Search the Worker's logs for `feed refresh <feed> failed`. No such line means the list was empty. Look on the provider's site for a new address. |
| `<feed>: never downloaded` | The same, for a feed that has never worked. |
| `the URLHAUS_AUTH_KEY secret is not set` | See [secrets.md](secrets.md). |
| `the refresh failed`, `BLOOM_KV is not configured` | No feed could be refreshed. Search the logs for `intel feed refresh failed`. |
| A late ping with no reason | The hourly job stopped, or PhishSOC couldn't reach Healthchecks.io or read when a feed was last downloaded. Search the logs for `feed check:`. |
