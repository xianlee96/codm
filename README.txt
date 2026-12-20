CODM COMBO CHECKER
==================

What it does
------------
Reads a username:password list, hits the login endpoint combo by combo, and sorts
every row into: HIT / BAD / BANNED / CAPTCHA / RATELIMIT / ERROR / UNKNOWN.
Live accounts go to hits.txt, everything else goes to results.jsonl.

Install
-------
  pip install requests

Quick start (PH / Garena)
-------------------------
  python codm_checker.py --input ph_mlbb_combos.txt --workers 8 --rps 5 --outdir out_garena

With proxies (recommended - direct gets flagged fast)
-----------------------------------------------------
  python codm_checker.py --input combos.txt --proxies proxies.txt --workers 20 --rps 0 --outdir out_garena

proxies.txt formats (one per line):
  1.2.3.4:8080
  1.2.3.4:8080:user:pass
  http://user:pass@1.2.3.4:8080
  socks5://user:pass@1.2.3.4:1080      (needs: pip install requests[socks])

Global / Activision
-------------------
  python codm_checker.py --input combos.txt --profile activision --outdir out_activ

Captcha handling
----------------
  --captcha-mode off     (default) just mark CAPTCHA and move on
  --captcha-mode pause   sleep --captcha-pause seconds (default 20) then retry once
  --captcha-mode rotate  mark that proxy bad and retry with another one

If the endpoint changes (Garena rotates these)
----------------------------------------------
  python codm_checker.py --profile garena --probe gooduser:goodpass baduser:badpass

That prints the raw response for a known-good and known-bad combo. Edit
config.json -> profiles.garena.url / params / form and the "rules" list until the
differences match HIT / BAD. Rules are regex / json_key / cookie / http checks,
evaluated in priority order, first match wins.

Outputs (in --outdir)
---------------------
  hits.txt              username:password, live accounts only
  hits_detail.jsonl     same + raw response/account info
  results.jsonl         every combo with status
  unknown_samples.jsonl raw bodies the rules could not classify

Resume
------
Re-run the same command after an interrupt. Already-checked combos are skipped
(network ERROR rows are retried).

Flags
-----
  --workers N         concurrent threads (default 8)
  --rps N             global requests/sec cap (default 5, 0 = unlimited)
  --timeout S         per-request timeout (default 15)
  --retries N         attempts per combo (default 3)
  --no-resume         ignore previous results.jsonl
