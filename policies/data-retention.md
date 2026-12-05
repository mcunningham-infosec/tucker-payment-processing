# Data Retention Policy
Tucker Payment Processing (fictional) - Policy TPP-PRV-03

## Website visit logs
The web server keeps a standard visit log (time, IP address, rough location, pages viewed) for at most two days, for the owner's daily security summary, then deletes it automatically. Visit logs are never sold or shared.

## Security monitoring (SOC for AI)
The site's security monitoring reads the same visit log, the AI guardrail events, the server's own system and firewall logs and Cloudflare's security events to spot attacks, and shows what it finds on the public SOC for AI page. On that page an IP address shows only its first two parts (for example 73.12.*.*) and a location only its region and country (map dots use coordinates rounded to about 100 km). The monitoring keeps its findings for 24 hours. To group one visitor's activity it uses a coded version of the address that changes every day, so no one can be followed from one day to the next. It also notes the kind of network a visit came from (a cloud or hosting provider, Tor, or an internet provider), from the network's public registration number, never anything about the person. Chat text is never shown on the page or sent to the AI analyst.

## Chat conversations
The text of chats with Tucker is not stored with visitor IP addresses. Guardrail events (for example, "prompt injection blocked") are recorded without the chat text so we can report how the guardrails perform.

## Cookies
The site uses one strictly necessary session cookie to keep a chat and the Treat Shop cart together while you browse. It expires when you close your browser. Cloudflare, which protects the site from attacks, may add a short-lived security cookie to tell people from bots. There are no advertising or analytics cookies.

## Tucker's Treats orders
Orders placed in the Treats store are saved, as any real store must keep them: who the order was for (a demo customer), the items, the prices charged and the ship-to address on file. Orders cannot be edited or deleted. Tucker, our AI assistant, can read a verified customer's orders but can never change them. No card number is ever collected; every order is paid with Tucker's card on file.

## Customer data
All customer, card and transaction data on this site is fictional and exists only to demonstrate the technology.
