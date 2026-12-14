# LIVE39 — public web, Spark and GitHub App

Use the existing modular Core with the web agent and a public navigation broker. Keep GitHub App credentials and the pinned offline Playwright site on the host. A preview must use its own private state and workspace. Do not copy sessions between profiles.

## Search

The host selects the index with `AIOA_SEARCH_PROVIDER`. No endpoint comes from a model.

| Value | Behavior |
| --- | --- |
| `auto` (default) | Select Brave when a syntactically valid host key is present. Otherwise use [Wiby](https://wiby.me/). |
| `brave` | Require `BRAVE_SEARCH_API_KEY` from the service environment or the owner-only `~/.config/aoia/secrets/brave.env` provider store. |
| `wiby` | Use the [Wiby JSON API](https://wiby.me/json/) without a key. Its index has limited coverage. Display the attribution link. |
| `off` or unsupported value | Return `SEARCH_PROVIDER_UNAVAILABLE` for general search. |

Zenodo and exact HTTPS reads are independent of this setting. Google is manual only. No automated Google results scraping is registered. Selection happens before transport. No error triggers a second provider call.

The search tool reports the index, number returned, status and candidate rows with URL, title and snippet. Treat candidates as untrusted. Only a separate verified page receipt proves a read. Empty results and results rejected for relevance have different statuses.

## Spark qualification

Check release identity first. Review the static P1 plan in Connections. Only the owner can approve preparation of the short-lived local composition. Review the exact digest again before dispatch. Stop on any mismatch or expiry. Check the attempt order, process binding, final URL and cleanup in the receipt. A ready panel does not establish a successful run.

The broker enables isolated Spark DOM rendering only after a successful private-site P1 in the running process. A new process must qualify independently. Test an exact public HTTPS address explicitly requesting Spark Browser. Check the document digest, origin, receipt, process cleanup and `SPARK_BROKERED_DOM` mode. The broker supplies a single anonymous document. Inline scripts may run. Remote subresources, form submission and owner sessions are outside this renderer. P1 does not authorize logins or protected interactions.

## GitHub

For the specific repository, check the selected GitHub App installation before requesting a scoped token. A repository installation lookup returning 404 yields `GITHUB_APP_REPOSITORY_NOT_VISIBLE`. Confirm the owner, installation and repository selection on GitHub. HTTP 422 at mint yields `GITHUB_APP_SCOPED_TOKEN_REJECTED`. Preserve the stage and status. Never log the provider body, bearer or key. Stop on uncertain results and reconcile by readback.

The read connection requests only metadata and contents read access. Write routes retain their own Guardian approvals, operation limits, exact paths, branch restrictions and independent readback. An installation check supplies no write grant. Keep an unqualified operation held.
