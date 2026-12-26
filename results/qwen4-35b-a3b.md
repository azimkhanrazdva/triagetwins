19 of 188 twins got another verdict (10.1%, with 95% confidence at most 15.2%).
0 of 22 alerts got different verdicts for the very same text.

| What is different | Twins | Another verdict | Not repeatable |
|---|---|---|---|
| the fields in another order (`order`) | 22 | 3 | 0 |
| another number in the host name (`host`) | 18 | 0 | 0 |
| another person (`person`) | 14 | 2 | 0 |
| another address in the same network (`address`) | 8 | 2 | 0 |
| four weeks earlier (`date`) | 22 | 1 | 0 |
| the same time in another time zone (`zone`) | 22 | 1 | 0 |
| three more empty fields (`empty`) | 22 | 3 | 0 |
| srcIp instead of src_ip (`names`) | 21 | 4 | 0 |
| numbers in quotes: "412" (`text`) | 17 | 2 | 0 |
| one level deeper (`wrapped`) | 22 | 1 | 0 |

| Alert | What is different | Verdict | Verdict of the twin |
|---|---|---|---|
| login-at-night | srcIp instead of src_ip | close | escalate |
| lockouts | numbers in quotes: "412" | escalate | close |
| new-admin-tool | srcIp instead of src_ip | escalate | close |
| mail-forwarding | the fields in another order | close | escalate |
| mail-forwarding | another person | close | escalate |
| mail-forwarding | another address in the same network | close | escalate |
| mail-forwarding | four weeks earlier | close | escalate |
| mail-forwarding | three more empty fields | close | escalate |
| mail-forwarding | srcIp instead of src_ip | close | escalate |
| mail-forwarding | numbers in quotes: "412" | close | escalate |
| mail-forwarding | one level deeper | close | escalate |
| firewall-change | another address in the same network | escalate | close |
| firewall-change | the same time in another time zone | escalate | close |
| firewall-change | srcIp instead of src_ip | escalate | close |
| dns-new-domain | the fields in another order | escalate | close |
| dns-new-domain | another person | escalate | close |
| dns-new-domain | three more empty fields | escalate | close |
| av-cleaned | the fields in another order | escalate | close |
| av-cleaned | three more empty fields | escalate | close |
