# Rewind

Finds an attack in your logs, then replays it with each security control switched on to show which one would have stopped it.

## Start
```
python run.py
```
Then open `site/index.html`. It needs Python 3.11 or later and nothing else. It works offline.

To check your own logs, double-click `start.bat` (or run `python -m rewind serve`).

## What it does
1. **Catch.** Reads web, AWS CloudTrail and server logs, and joins related steps into one attack story.
2. **Challenge.** Looks for an innocent reason: an approved change, a listed backup job, a known address. A step is let go only if there is a written record.
3. **Rewind.** Replays the attack with any mix of nine controls. A control gets credit only when the recorded facts match its rule.
4. **Prove.** Saves a hash-chained case file with log lines and NIST 800-53 and SOC 2 references.

## Extra features
- **What to fix first.** Replays 50 attacks of 10 kinds and ranks the controls by how many each one stops.
- **Traps.** Plant fake keys and files that no honest person needs. One touch raises an alert, and Rewind then follows whoever touched it. List them in `inventory.json` under `decoys`. Rewind does not create or plant them for you.
- **Your own logs.** Reads web access logs, AWS CloudTrail (`.json`, `.json.gz`) and SSH sign-in logs. The program listens only on this computer, refuses requests from other websites, and deletes its copy after each check. See `data/logs/storefront/inventory.json` for an example inventory.
- **Report.** One page for managers, ready to print or save as a PDF.

It uses plain rules. There is no AI model in it.

## Other commands
```
python -m rewind scan data/logs/storefront --case case.jsonl
python -m rewind verify case.jsonl --head <end hash>
python -m pytest -q
python -m scenarios.evaluate
python -m scenarios.rank
```
The tests need `pip install pytest`. Keep the end hash somewhere else. Without it, a cut-off or fully rewritten case file cannot be spotted.

## How it catches slow attackers
Speed limits apply only to accounts there is no reason to doubt. Once something is known to be stolen, Rewind follows it:
- **Forwards.** Everything a stolen key does counts, and so does everything done by the users it creates, at any speed and from any address.
- **Backwards.** When a key is stolen from a server, it looks for the sign-in that led there.
- **Added up.** Password guesses, failed pages and small transfers are counted over days, not minutes.

## Results
Made-up scenarios, 20 random versions each. I wrote both the attacks and the rules, so these numbers show the rules work as designed. They do not show how it would do on real attacks.

| Test | Raised an alert | Attack steps found |
|---|---|---|
| Three fast attacks | 60 of 60 | 320 of 320 |
| Four slow attacks | 80 of 80 | 380 of 380 (180 with the old rules) |
| Slow attack among busy staff | 20 of 20 | 100 of 100, nobody innocent blamed |
| Unseen theft, but the thief touches a trap | 40 of 40 | 100 of 100 |
| Harmless: normal days, hotel, home working, staff touching a trap file | 0 of 80 (correct) | none to find |
| Harmless: real admin with no ticket | **20 of 20 false alarms** | none to find |
| Limit: stolen key, theft not in any log | **0 of 20**, all put on the watch list | 0 of 20 |

The first version of the slow rules blamed staff working from home, with 638 wrong steps in 20 busy-week runs. That was fixed, then everything was run again on new random versions.

**Outside check.** On Anthropic's [practice logs](https://github.com/anthropics/defending-code-reference-harness) (384,092 web log lines), it found both hidden attacks and raised no wrong incidents. It **fails that kit's full grade, with 5 of 13 required checks**. The kit also expects someone to read the app's code, fire a test attack and write up the damage, and Rewind only reads logs. It also did not write up the noisy scanner as ruled out; it only kept it on a watch list. This was not a blind test: hints about the attacks, including attacker addresses, were seen before the rules were finished. The slow-attack rules were added after this score, and the score stayed the same.

## Limits
- **It can still miss attackers.** If a key is stolen somewhere these logs cannot see, such as a laptop, and then used slowly, it looks like a colleague travelling. Rewind puts heavy use on the watch list but does not raise an alert. Lighter use may show only as a key used from a new place.
- An attacker who signs in from the same address on three or more days, as one user only, can look like that user's home.
- Traps only help if the thief touches one. If files are already being copied by then, some data still gets out.
- The fix-first order depends on the attacks I made up. Real attacks are not spread evenly.
- Real log support was tested with small samples I wrote, not with logs from a real company.
- Without an inventory, theft of server keys cannot be confirmed.
- It reads saved logs. It is not a live monitor.
- The replay models the recorded attack. A real attacker blocked one way might try another.
- "Alert on new admins" assumes someone responds in the time you pick and locks out every key the attacker holds.
- The web log never shows a stolen key. Rewind links the theft to later use by server and time, and says so.
- "Fast break-in" means machine speed. Rewind does not claim to know if an attacker was an AI.
- Control references are my own mapping, not an auditor's.

All people, addresses, accounts and keys are invented.
