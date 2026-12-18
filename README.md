# SentientLogs public-feed scanner

Reads the public catalogue feeds of Australian Shopify stores (products.json, collections.json, meta.json, sitemaps)
for [SentientLogs](https://sentientlogs.com). It identifies itself as `SentientLogsBot`, obeys robots.txt, and waits
at least 2 seconds between requests to any one site. Store owners can opt out at https://sentientlogs.com/opt-out or by
disallowing `SentientLogsBot` in robots.txt. Contact: crawler@sentientlogs.com
