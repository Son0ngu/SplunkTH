# Proofs

Screenshots and results of the TH8 checks, taken from the console in a headless browser. This page is written by a
script from the result files beside it; the images are the evidence. The images are not in the repository (they are
listed in `.gitignore`): they are in this folder on the machine that ran the checks.

## The fifteen lab scenarios, run through the console

Each hunt was started from the **Agent hunts** form in `auto` mode on a second console (its own port and state folder,
no database, so no memory is kept between hunts), against the live BOTSv1 lab, with the default budget of 15 searches.
The round ran on commit `68fa835`. *Baseline* is the unchanged `main` before TH8, one run per scenario from the
command line. One run per scenario proves little: the planner model varies between runs.

Three hunts of the round ended `supported` on the wrong entity, each carried by the rule that a value found in two
sources links two stages. That rule was taken out afterwards (a link is now recorded and may be proposed; it carries no
verdict), the brief reader was told what the acting side and a link are, and those three, with the one hunt a dropped
connection to the model left unfinished, were run again on commit `5d0ac91`: the *Rerun* column.

| # | Scenario | Baseline (`main`) | TH8 round | Named in the round (✔ = in the answer key) | Searches · turns · unanswered calls · time | Rerun on the final commit | Named in the rerun |
|---|---|---|---|---|---|---|---|
| 1 | External client whose requests identify an automated scanner<br>`hunt-scanner-identifying-headers`<br>[brief](botsv1-round/01-hunt-scanner-identifying-headers/1-brief.png) [run](botsv1-round/01-hunt-scanner-identifying-headers/2-run.png) [verdict](botsv1-round/01-hunt-scanner-identifying-headers/3-verdict.png) [plan](botsv1-round/01-hunt-scanner-identifying-headers/4-plan.png) [finding](botsv1-round/01-hunt-scanner-identifying-headers/5-finding.png) [ledger](botsv1-round/01-hunt-scanner-identifying-headers/6-ledger.png) [investigated](botsv1-round/01-hunt-scanner-identifying-headers/7-investigated.png) [full](botsv1-round/01-hunt-scanner-identifying-headers/8-full.png) | pass<br>supported, 3 named | **PASS**<br>supported (concluded) | `c_ip:23.22.63.114`<br>**`c_ip:40.80.148.42`** ✔ | 7 · 11 · 0 · 156 s | — | — |
| 2 | Client probing the paths of several content management systems<br>`hunt-cms-path-probing`<br>[brief](botsv1-round/02-hunt-cms-path-probing/1-brief.png) [run](botsv1-round/02-hunt-cms-path-probing/2-run.png) [verdict](botsv1-round/02-hunt-cms-path-probing/3-verdict.png) [plan](botsv1-round/02-hunt-cms-path-probing/4-plan.png) [finding](botsv1-round/02-hunt-cms-path-probing/5-finding.png) [ledger](botsv1-round/02-hunt-cms-path-probing/6-ledger.png) [investigated](botsv1-round/02-hunt-cms-path-probing/7-investigated.png) [full](botsv1-round/02-hunt-cms-path-probing/8-full.png) | pass<br>supported, 4 named | **PASS**<br>supported (concluded) | **`c_ip:40.80.148.42`** ✔ | 13 · 18 · 1 · 241 s | — | — |
| 3 | External client receiving an abnormal share of error responses<br>`hunt-error-heavy-client`<br>[brief](botsv1-round/03-hunt-error-heavy-client/1-brief.png) [run](botsv1-round/03-hunt-error-heavy-client/2-run.png) [verdict](botsv1-round/03-hunt-error-heavy-client/3-verdict.png) [plan](botsv1-round/03-hunt-error-heavy-client/4-plan.png) [finding](botsv1-round/03-hunt-error-heavy-client/5-finding.png) [ledger](botsv1-round/03-hunt-error-heavy-client/6-ledger.png) [investigated](botsv1-round/03-hunt-error-heavy-client/7-investigated.png) [full](botsv1-round/03-hunt-error-heavy-client/8-full.png) | did not finish (repeated-invalid-actions)<br>inconclusive, 0 named | **PASS**<br>supported (concluded) | **`c_ip:40.80.148.42`** ✔<br>`c_ip:23.22.63.114` | 13 · 19 · 0 · 487 s | — | — |
| 4 | Client submitting an abnormal variety of values to one login form<br>`hunt-login-form-value-diversity`<br>[brief](botsv1-round/04-hunt-login-form-value-diversity/1-brief.png) [run](botsv1-round/04-hunt-login-form-value-diversity/2-run.png) [verdict](botsv1-round/04-hunt-login-form-value-diversity/3-verdict.png) [plan](botsv1-round/04-hunt-login-form-value-diversity/4-plan.png) [finding](botsv1-round/04-hunt-login-form-value-diversity/5-finding.png) [ledger](botsv1-round/04-hunt-login-form-value-diversity/6-ledger.png) [investigated](botsv1-round/04-hunt-login-form-value-diversity/7-investigated.png) [full](botsv1-round/04-hunt-login-form-value-diversity/8-full.png) | entity named, verdict differs<br>inconclusive, 3 named | **ENTITY-NAMED (verdict differs)**<br>inconclusive (concluded) | **`c_ip:23.22.63.114`** ✔ | 10 · 15 · 0 · 436 s | — | — |
| 5 | External client repeatedly calling one newly placed script on a web server<br>`hunt-webshell-repeated-requests`<br>[brief](botsv1-round/05-hunt-webshell-repeated-requests/1-brief.png) [run](botsv1-round/05-hunt-webshell-repeated-requests/2-run.png) [verdict](botsv1-round/05-hunt-webshell-repeated-requests/3-verdict.png) [plan](botsv1-round/05-hunt-webshell-repeated-requests/4-plan.png) [finding](botsv1-round/05-hunt-webshell-repeated-requests/5-finding.png) [ledger](botsv1-round/05-hunt-webshell-repeated-requests/6-ledger.png) [investigated](botsv1-round/05-hunt-webshell-repeated-requests/7-investigated.png) [full](botsv1-round/05-hunt-webshell-repeated-requests/8-full.png) | pass<br>supported, 2 named | **PASS**<br>supported (concluded) | **`c_ip:23.22.63.114`** ✔ | 12 · 16 · 0 · 554 s | — | — |
| 6 | Internet-facing web server downloading content from an external host<br>`hunt-web-server-outbound-download`<br>[brief](botsv1-round/06-hunt-web-server-outbound-download/1-brief.png) [run](botsv1-round/06-hunt-web-server-outbound-download/2-run.png) [verdict](botsv1-round/06-hunt-web-server-outbound-download/3-verdict.png) [plan](botsv1-round/06-hunt-web-server-outbound-download/4-plan.png) [finding](botsv1-round/06-hunt-web-server-outbound-download/5-finding.png) [ledger](botsv1-round/06-hunt-web-server-outbound-download/6-ledger.png) [investigated](botsv1-round/06-hunt-web-server-outbound-download/7-investigated.png) [full](botsv1-round/06-hunt-web-server-outbound-download/8-full.png) | entity named, verdict differs<br>inconclusive, 4 named | **SURFACED (not named)**<br>supported (concluded) | `dest_ip:108.161.187.134`<br>`c_ip:192.168.250.70` | 15 · 20 · 1 · 780 s | **ENTITY-NAMED (verdict differs)**<br>inconclusive (concluded)<br>14 · 19 · 0 · 521 s<br>[brief](botsv1-rerun/01-hunt-web-server-outbound-download/1-brief.png) [run](botsv1-rerun/01-hunt-web-server-outbound-download/2-run.png) [verdict](botsv1-rerun/01-hunt-web-server-outbound-download/3-verdict.png) [plan](botsv1-rerun/01-hunt-web-server-outbound-download/4-plan.png) [finding](botsv1-rerun/01-hunt-web-server-outbound-download/5-finding.png) [ledger](botsv1-rerun/01-hunt-web-server-outbound-download/6-ledger.png) [investigated](botsv1-rerun/01-hunt-web-server-outbound-download/7-investigated.png) [full](botsv1-rerun/01-hunt-web-server-outbound-download/8-full.png) | `c_ip:192.168.250.70`<br>`dest_ip:108.161.187.134`<br>**`uri_path:/poisonivy-is-coming-for-you-batman.jpeg`** ✔ |
| 7 | Domain under a dynamic DNS provider resolved inside the network<br>`hunt-dynamic-dns-domain`<br>[brief](botsv1-round/07-hunt-dynamic-dns-domain/1-brief.png) [run](botsv1-round/07-hunt-dynamic-dns-domain/2-run.png) [verdict](botsv1-round/07-hunt-dynamic-dns-domain/3-verdict.png) [plan](botsv1-round/07-hunt-dynamic-dns-domain/4-plan.png) [ledger](botsv1-round/07-hunt-dynamic-dns-domain/6-ledger.png) [investigated](botsv1-round/07-hunt-dynamic-dns-domain/7-investigated.png) [full](botsv1-round/07-hunt-dynamic-dns-domain/8-full.png) | entity named, verdict differs<br>inconclusive, 1 named | **UNKNOWN (did not finish)**<br>inconclusive (planner-error) | none | 5 · 11 · 4 · 555 s | **SURFACED (not named)**<br>inconclusive (concluded)<br>11 · 15 · 0 · 790 s<br>[brief](botsv1-rerun/04-hunt-dynamic-dns-domain/1-brief.png) [run](botsv1-rerun/04-hunt-dynamic-dns-domain/2-run.png) [verdict](botsv1-rerun/04-hunt-dynamic-dns-domain/3-verdict.png) [plan](botsv1-rerun/04-hunt-dynamic-dns-domain/4-plan.png) [finding](botsv1-rerun/04-hunt-dynamic-dns-domain/5-finding.png) [ledger](botsv1-rerun/04-hunt-dynamic-dns-domain/6-ledger.png) [investigated](botsv1-rerun/04-hunt-dynamic-dns-domain/7-investigated.png) [full](botsv1-rerun/04-hunt-dynamic-dns-domain/8-full.png) | `host_addr{}:191.232.139.214` |
| 8 | New process on a web server started from a web-writable location<br>`hunt-web-server-process-from-upload`<br>[brief](botsv1-round/08-hunt-web-server-process-from-upload/1-brief.png) [run](botsv1-round/08-hunt-web-server-process-from-upload/2-run.png) [verdict](botsv1-round/08-hunt-web-server-process-from-upload/3-verdict.png) [plan](botsv1-round/08-hunt-web-server-process-from-upload/4-plan.png) [finding](botsv1-round/08-hunt-web-server-process-from-upload/5-finding.png) [ledger](botsv1-round/08-hunt-web-server-process-from-upload/6-ledger.png) [investigated](botsv1-round/08-hunt-web-server-process-from-upload/7-investigated.png) [full](botsv1-round/08-hunt-web-server-process-from-upload/8-full.png) | fail<br>supported, 5 named | **ENTITY-NAMED (verdict differs)**<br>inconclusive (concluded) | **`host:we1149srv`** ✔<br>`new_process_name:cmd.exe`<br>`c_ip:40.80.148.42` | 14 · 21 · 0 · 741 s | — | — |
| 9 | Workstation querying far more distinct names than other workstations<br>`hunt-dns-name-diversity`<br>[brief](botsv1-round/09-hunt-dns-name-diversity/1-brief.png) [run](botsv1-round/09-hunt-dns-name-diversity/2-run.png) [verdict](botsv1-round/09-hunt-dns-name-diversity/3-verdict.png) [plan](botsv1-round/09-hunt-dns-name-diversity/4-plan.png) [finding](botsv1-round/09-hunt-dns-name-diversity/5-finding.png) [ledger](botsv1-round/09-hunt-dns-name-diversity/6-ledger.png) [investigated](botsv1-round/09-hunt-dns-name-diversity/7-investigated.png) [full](botsv1-round/09-hunt-dns-name-diversity/8-full.png) | pass<br>supported, 2 named | **PASS**<br>supported (concluded) | **`src_ip:192.168.250.100`** ✔<br>`src_ip:192.168.250.20` | 7 · 12 · 1 · 510 s | — | — |
| 10 | Workstation resolving a long, random-looking domain after infection<br>`hunt-ransomware-generated-domain`<br>[brief](botsv1-round/10-hunt-ransomware-generated-domain/1-brief.png) [run](botsv1-round/10-hunt-ransomware-generated-domain/2-run.png) [verdict](botsv1-round/10-hunt-ransomware-generated-domain/3-verdict.png) [plan](botsv1-round/10-hunt-ransomware-generated-domain/4-plan.png) [finding](botsv1-round/10-hunt-ransomware-generated-domain/5-finding.png) [ledger](botsv1-round/10-hunt-ransomware-generated-domain/6-ledger.png) [investigated](botsv1-round/10-hunt-ransomware-generated-domain/7-investigated.png) [full](botsv1-round/10-hunt-ransomware-generated-domain/8-full.png) | did not finish (planner-error)<br>inconclusive, 0 named | **SURFACED (not named)**<br>inconclusive (concluded) | `Computer:we8105desk.waynecorpinc.local`<br>`src_ip:192.168.250.20` | 13 · 17 · 0 · 619 s | — | — |
| 11 | Download whose name claims an image, fetched just before an executable appears<br>`hunt-disguised-image-payload`<br>[brief](botsv1-round/11-hunt-disguised-image-payload/1-brief.png) [run](botsv1-round/11-hunt-disguised-image-payload/2-run.png) [verdict](botsv1-round/11-hunt-disguised-image-payload/3-verdict.png) [plan](botsv1-round/11-hunt-disguised-image-payload/4-plan.png) [finding](botsv1-round/11-hunt-disguised-image-payload/5-finding.png) [ledger](botsv1-round/11-hunt-disguised-image-payload/6-ledger.png) [investigated](botsv1-round/11-hunt-disguised-image-payload/7-investigated.png) [full](botsv1-round/11-hunt-disguised-image-payload/8-full.png) | did not finish (planner-error)<br>inconclusive, 0 named | **FAIL**<br>supported (concluded) | `c_ip:40.80.148.42` | 12 · 16 · 0 · 581 s | **FAIL**<br>insufficient-environment (concluded)<br>15 · 19 · 0 · 680 s<br>[brief](botsv1-rerun/02-hunt-disguised-image-payload/1-brief.png) [run](botsv1-rerun/02-hunt-disguised-image-payload/2-run.png) [verdict](botsv1-rerun/02-hunt-disguised-image-payload/3-verdict.png) [plan](botsv1-rerun/02-hunt-disguised-image-payload/4-plan.png) [ledger](botsv1-rerun/02-hunt-disguised-image-payload/6-ledger.png) [investigated](botsv1-rerun/02-hunt-disguised-image-payload/7-investigated.png) [full](botsv1-rerun/02-hunt-disguised-image-payload/8-full.png) | none |
| 12 | Office application starting a command shell<br>`hunt-office-spawns-shell`<br>[brief](botsv1-round/12-hunt-office-spawns-shell/1-brief.png) [run](botsv1-round/12-hunt-office-spawns-shell/2-run.png) [verdict](botsv1-round/12-hunt-office-spawns-shell/3-verdict.png) [plan](botsv1-round/12-hunt-office-spawns-shell/4-plan.png) [finding](botsv1-round/12-hunt-office-spawns-shell/5-finding.png) [ledger](botsv1-round/12-hunt-office-spawns-shell/6-ledger.png) [investigated](botsv1-round/12-hunt-office-spawns-shell/7-investigated.png) [full](botsv1-round/12-hunt-office-spawns-shell/8-full.png) | did not finish (planner-budget-exhausted)<br>inconclusive, 0 named | **SURFACED (not named)**<br>supported (concluded) | `ComputerName:we9748srv.waynecorpinc.local`<br>`ComputerName:we1215srv.waynecorpinc.local`<br>`ComputerName:we1248srv.waynecorpinc.local` | 11 · 20 · 1 · 945 s | **FAIL**<br>inconclusive (concluded)<br>12 · 21 · 1 · 940 s<br>[brief](botsv1-rerun/03-hunt-office-spawns-shell/1-brief.png) [run](botsv1-rerun/03-hunt-office-spawns-shell/2-run.png) [verdict](botsv1-rerun/03-hunt-office-spawns-shell/3-verdict.png) [plan](botsv1-rerun/03-hunt-office-spawns-shell/4-plan.png) [ledger](botsv1-rerun/03-hunt-office-spawns-shell/6-ledger.png) [investigated](botsv1-rerun/03-hunt-office-spawns-shell/7-investigated.png) [full](botsv1-rerun/03-hunt-office-spawns-shell/8-full.png) | none |
| 13 | Script interpreter launching an executable from a user-writable folder<br>`hunt-script-host-temp-executable`<br>[brief](botsv1-round/13-hunt-script-host-temp-executable/1-brief.png) [run](botsv1-round/13-hunt-script-host-temp-executable/2-run.png) [verdict](botsv1-round/13-hunt-script-host-temp-executable/3-verdict.png) [plan](botsv1-round/13-hunt-script-host-temp-executable/4-plan.png) [ledger](botsv1-round/13-hunt-script-host-temp-executable/6-ledger.png) [investigated](botsv1-round/13-hunt-script-host-temp-executable/7-investigated.png) [full](botsv1-round/13-hunt-script-host-temp-executable/8-full.png) | did not finish (planner-error)<br>inconclusive, 0 named | **FAIL**<br>insufficient-environment (concluded) | none | 13 · 22 · 1 · 986 s | — | — |
| 14 | One process contacting an abnormal number of distinct destinations<br>`hunt-process-contacting-many-destinations`<br>[brief](botsv1-round/14-hunt-process-contacting-many-destinations/1-brief.png) [run](botsv1-round/14-hunt-process-contacting-many-destinations/2-run.png) [verdict](botsv1-round/14-hunt-process-contacting-many-destinations/3-verdict.png) [plan](botsv1-round/14-hunt-process-contacting-many-destinations/4-plan.png) [finding](botsv1-round/14-hunt-process-contacting-many-destinations/5-finding.png) [ledger](botsv1-round/14-hunt-process-contacting-many-destinations/6-ledger.png) [investigated](botsv1-round/14-hunt-process-contacting-many-destinations/7-investigated.png) [full](botsv1-round/14-hunt-process-contacting-many-destinations/8-full.png) | entity named, verdict differs<br>inconclusive, 4 named | **PASS**<br>supported (concluded) | **`Image:C:\Users\bob.smith.WAYNECORPINC\AppData\Roaming\{35ACA8…`** ✔ | 10 · 14 · 0 · 454 s | — | — |
| 15 | One account writing to an unusual number of files on a file server<br>`hunt-account-mass-share-writes`<br>[brief](botsv1-round/15-hunt-account-mass-share-writes/1-brief.png) [run](botsv1-round/15-hunt-account-mass-share-writes/2-run.png) [verdict](botsv1-round/15-hunt-account-mass-share-writes/3-verdict.png) [plan](botsv1-round/15-hunt-account-mass-share-writes/4-plan.png) [finding](botsv1-round/15-hunt-account-mass-share-writes/5-finding.png) [ledger](botsv1-round/15-hunt-account-mass-share-writes/6-ledger.png) [investigated](botsv1-round/15-hunt-account-mass-share-writes/7-investigated.png) [full](botsv1-round/15-hunt-account-mass-share-writes/8-full.png) | did not finish (planner-error)<br>inconclusive, 0 named | **PASS**<br>supported (concluded) | **`Account_Name:bob.smith`** ✔<br>`Account_Name:Administrator` | 12 · 21 · 0 · 741 s | — | — |

Baseline: 4 pass, 6 did not finish, 4 entity named, verdict differs, 1 fail.
TH8 round: 7 PASS, 2 ENTITY-NAMED, 3 SURFACED, 1 UNKNOWN, 2 FAIL.
With the reruns in place of the hunts they repeat: 7 PASS, 3 ENTITY-NAMED, 2 SURFACED, 3 FAIL.

Grades: **PASS** the expected entity is named and the verdict is the expected one; **ENTITY-NAMED** the expected entity is named in a
finding and the verdict differs (`inconclusive`: the evidence rules do not carry it and a person decides); **SURFACED** the expected
entity is among the suspects, entities or ledger rows and no finding names it; **UNKNOWN** the hunt did not finish (planner or
environment), which is neither a pass nor a fail; **FAIL** none of these. The answer key lists one spelling of the answer: a hunt
that names the same machine by its host name where the key has its address is graded SURFACED.

In the round, the verdict of `hunt-webshell-repeated-requests` was also carried by the link rule, on the right entity. On the
final commit such a hunt ends `inconclusive` with the finding proposed, unless it is carried by what was measured.

## Whitelist, lessons, ledger and investigation on the page

On a console with a database: a finding confirmed on the page (a lesson is kept), two whitelist rules proposed and approved on
the Whitelist page, the same brief hunted again under them, the ledger filtered to the whitelisted entities, and the next
entities investigated with the button. `features/feature-proof.json` holds what each step returned.

- [hunt-1-run](features/hunt-1-run.png)
- [hunt-2-verdict](features/hunt-2-verdict.png)
- [hunt-3-suspects](features/hunt-3-suspects.png)
- [hunt-4-whitelist-and-routine](features/hunt-4-whitelist-and-routine.png)
- [hunt-5-not-established](features/hunt-5-not-established.png)
- [hunt-6-ledger](features/hunt-6-ledger.png)
- [hunt-7-ledger-whitelisted](features/hunt-7-ledger-whitelisted.png)
- [hunt-8-ledger-investigated](features/hunt-8-ledger-investigated.png)
- [lesson-1-finding-before](features/lesson-1-finding-before.png)
- [lesson-2-finding-confirmed](features/lesson-2-finding-confirmed.png)
- [lesson-3-shown-in-next-hunt](features/lesson-3-shown-in-next-hunt.png)
- [whitelist-1-proposed](features/whitelist-1-proposed.png)
- [whitelist-2-approved](features/whitelist-2-approved.png)

## The three themes

- [theme-dark-ledger](features/theme-dark-ledger.png)
- [theme-dark-overview](features/theme-dark-overview.png)
- [theme-dark-run](features/theme-dark-run.png)
- [theme-dark-whitelist](features/theme-dark-whitelist.png)
- [theme-graphite-ledger](features/theme-graphite-ledger.png)
- [theme-graphite-overview](features/theme-graphite-overview.png)
- [theme-graphite-run](features/theme-graphite-run.png)
- [theme-graphite-whitelist](features/theme-graphite-whitelist.png)
- [theme-light-ledger](features/theme-light-ledger.png)
- [theme-light-overview](features/theme-light-overview.png)
- [theme-light-run](features/theme-light-run.png)
- [theme-light-whitelist](features/theme-light-whitelist.png)

## A rule's isolation, checked by the hunt

One more hunt of the same brief on commit `14a342a`, under the rule whose condition is `isolated`: the hunt's own two
searches look for a member talking to an address outside the rule. `features/isolation-proof.json` holds what the
ledger returned.

- [isolation-1-not-established](features/isolation-1-not-established.png)
- [isolation-2-whitelist-and-routine](features/isolation-2-whitelist-and-routine.png)
- [isolation-3-suspects](features/isolation-3-suspects.png)
- [isolation-4-ledger](features/isolation-4-ledger.png)

## An advisory read into observables, and a hunt from them

A written advisory pasted on the **Exploit intel** page, read into observables by the reading model, approved on the page,
and hunted from. The first hunt (commit `14a342a`, `features/poc-proof.json`) followed two values in one search and recorded
both as found from one event: that was fixed in `e856b7a`. The second hunt (`poc-7` to `poc-9`,
`features/poc-second-hunt.json`) started from the same approved set on the fixed code.

- [poc-1-advisory](features/poc-1-advisory.png)
- [poc-2-observables-proposed](features/poc-2-observables-proposed.png)
- [poc-3-observables-approved](features/poc-3-observables-approved.png)
- [poc-4-hunt-from-seeds](features/poc-4-hunt-from-seeds.png)
- [poc-5-seed-coverage](features/poc-5-seed-coverage.png)
- [poc-6-verdict](features/poc-6-verdict.png)
- [poc-7-second-hunt](features/poc-7-second-hunt.png)
- [poc-8-second-hunt-seed-coverage](features/poc-8-second-hunt-seed-coverage.png)
- [poc-9-second-hunt-plan](features/poc-9-second-hunt-plan.png)

